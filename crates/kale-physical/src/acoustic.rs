//! Acoustic anomaly classification.
//!
//! A few seconds of audio are analysed in memory and discarded; only the verdict leaves this
//! module, so no conversation is ever stored. The classifier is a small set of physical
//! measurements (onset, spectral balance, tonality, rhythm) rather than a trained network, which
//! keeps every decision explainable.

use kale_core::{event::AcousticClass, incident::probability};
use rustfft::{Fft, FftPlanner, num_complex::Complex};
use serde::Serialize;
use std::sync::Arc;

pub const SAMPLE_RATE: u32 = 16_000;
const FRAME: usize = 512;
const HOP: usize = 256;
/// A Hann-windowed pure tone puts two thirds of its energy into one of 254 bins, which is 22 dB
/// above the mean. Nothing can exceed that, and only real tones come close.
const PURE_TONE_DB: f64 = 18.5;

#[derive(Clone, Copy, Debug, PartialEq, Serialize)]
pub struct Features {
    /// Peak level relative to full scale.
    pub level_db: f64,
    /// Largest rise within 32 ms.
    pub onset_db: f64,
    /// Share of energy below 400 Hz, 400 to 2500 Hz and above 3500 Hz in the loud part.
    pub low: f64,
    pub mid: f64,
    pub high: f64,
    /// Peak bin over mean bin in decibels. High for pure tones.
    pub tonality_db: f64,
    pub dominant_hz: f64,
    /// Share of the clip that is close to the peak level.
    pub sustained: f64,
    /// Bursts per second.
    pub burst_rate: f64,
    /// Time to fall by 20 dB after the loudest moment.
    pub decay_ms: f64,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Verdict {
    pub class: AcousticClass,
    pub confidence: f64,
    pub features: Features,
}

pub struct AcousticClassifier {
    fft: Arc<dyn Fft<f32>>,
    window: Vec<f32>,
}

impl Default for AcousticClassifier {
    fn default() -> Self {
        let window =
            (0..FRAME).map(|i| 0.5 - 0.5 * (i as f32 / FRAME as f32 * std::f32::consts::TAU).cos()).collect();
        Self { fft: FftPlanner::new().plan_fft_forward(FRAME), window }
    }
}

impl AcousticClassifier {
    /// Classifies 16 kHz mono PCM. Needs at least a quarter of a second.
    pub fn classify(&self, pcm: &[i16]) -> Option<Verdict> {
        let f = self.measure(pcm)?;
        let quiet = f.level_db < -42.0;
        // Log-odds for each class from its physical signature, in decibans.
        let add = |cond: bool, yes: f64, no: f64| if cond { yes } else { no };
        let scores = [
            (
                AcousticClass::GlassBreak,
                -14.0
                    + add(f.onset_db > 18.0, 9.0, -14.0)
                    + add(f.high > 0.45, 14.0, -12.0)
                    + add(f.low < 0.2, 3.0, -6.0)
                    + add(f.tonality_db < PURE_TONE_DB, 4.0, -14.0)
                    + add((60.0..900.0).contains(&f.decay_ms), 4.0, -6.0),
            ),
            (
                AcousticClass::Impact,
                -14.0
                    + add(f.onset_db > 18.0, 9.0, -14.0)
                    + add(f.low > 0.55, 14.0, -12.0)
                    + add(f.high < 0.15, 4.0, -6.0)
                    + add(f.decay_ms < 450.0, 4.0, -6.0)
                    + add(f.sustained < 0.35, 3.0, -8.0),
            ),
            (
                AcousticClass::SmokeAlarm,
                -16.0
                    + add((2_700.0..3_800.0).contains(&f.dominant_hz), 12.0, -18.0)
                    + add(f.tonality_db > PURE_TONE_DB, 14.0, -14.0)
                    + add(f.sustained > 0.25, 6.0, -8.0),
            ),
            (
                AcousticClass::DogBark,
                -14.0
                    + add(f.mid > 0.5, 8.0, -10.0)
                    + add(f.onset_db > 18.0, 5.0, -8.0)
                    + add((1.0..6.0).contains(&f.burst_rate), 6.0, -6.0)
                    + add((300.0..1_600.0).contains(&f.dominant_hz), 5.0, -6.0)
                    + add(f.sustained < 0.5, 3.0, -4.0)
                    + add(f.level_db > -20.0, 2.0, -4.0),
            ),
            (
                AcousticClass::Speech,
                -10.0
                    + add(f.onset_db < 18.0, 5.0, -6.0)
                    + add(f.mid + f.low > 0.75, 5.0, -8.0)
                    + add(f.high < 0.25, 3.0, -4.0)
                    + add((0.25..0.95).contains(&f.sustained), 4.0, -4.0)
                    + add(f.tonality_db < PURE_TONE_DB, 2.0, -8.0),
            ),
        ];
        let best = scores.into_iter().max_by(|a, b| a.1.total_cmp(&b.1))?;
        let (class, db) = if quiet || best.1 < 3.0 { (AcousticClass::Ambient, 6.0) } else { best };
        Some(Verdict { class, confidence: probability(db), features: f })
    }

    fn measure(&self, pcm: &[i16]) -> Option<Features> {
        if pcm.len() < SAMPLE_RATE as usize / 4 {
            return None;
        }
        let frames = (pcm.len() - FRAME) / HOP + 1;
        let mut levels = Vec::with_capacity(frames);
        let mut spectra: Vec<Vec<f32>> = Vec::with_capacity(frames);
        let mut buffer = vec![Complex::default(); FRAME];
        for i in 0..frames {
            let chunk = &pcm[i * HOP..i * HOP + FRAME];
            for ((slot, s), w) in buffer.iter_mut().zip(chunk).zip(&self.window) {
                *slot = Complex::new(f32::from(*s) / 32_768.0 * w, 0.0);
            }
            self.fft.process(&mut buffer);
            let power: Vec<f32> = buffer[..FRAME / 2].iter().map(|c| c.norm_sqr()).collect();
            let rms =
                (chunk.iter().map(|s| (f64::from(*s) / 32_768.0).powi(2)).sum::<f64>() / FRAME as f64).sqrt();
            levels.push(20.0 * rms.max(1e-6).log10());
            spectra.push(power);
        }
        let (peak_at, level_db) = levels.iter().copied().enumerate().max_by(|a, b| a.1.total_cmp(&b.1))?;
        let onset_db = levels.windows(3).map(|w| w[2] - w[0]).fold(0.0, f64::max);
        let loud: Vec<usize> = (0..frames).filter(|i| levels[*i] > level_db - 12.0).collect();
        let mut mean = vec![0f64; FRAME / 2];
        for i in &loud {
            for (m, p) in mean.iter_mut().zip(&spectra[*i]) {
                *m += f64::from(*p);
            }
        }
        let bin_hz = f64::from(SAMPLE_RATE) / FRAME as f64;
        let band = |from: f64, to: f64| {
            mean.iter()
                .enumerate()
                .filter(|(i, _)| (from..to).contains(&(*i as f64 * bin_hz)))
                .map(|(_, p)| p)
                .sum::<f64>()
        };
        let total = band(40.0, 8_000.0).max(1e-12);
        let (dominant, top) = mean.iter().copied().enumerate().skip(2).max_by(|a, b| a.1.total_cmp(&b.1))?;
        let average = mean.iter().skip(2).sum::<f64>() / (mean.len() - 2) as f64;
        let seconds = frames as f64 * HOP as f64 / f64::from(SAMPLE_RATE);
        let bursts =
            levels.windows(2).filter(|w| w[0] < level_db - 9.0 && w[1] >= level_db - 9.0).count().max(1);
        let decay = levels[peak_at..].iter().position(|l| *l < level_db - 20.0).unwrap_or(frames - peak_at);
        Some(Features {
            level_db,
            onset_db,
            low: band(40.0, 400.0) / total,
            mid: band(400.0, 2_500.0) / total,
            high: band(3_500.0, 8_000.0) / total,
            tonality_db: 10.0 * (top / average.max(1e-18)).log10(),
            dominant_hz: dominant as f64 * bin_hz,
            sustained: levels.iter().filter(|l| **l > level_db - 6.0).count() as f64 / frames as f64,
            burst_rate: bursts as f64 / seconds,
            decay_ms: decay as f64 * HOP as f64 / f64::from(SAMPLE_RATE) * 1000.0,
        })
    }
}

/// Deterministic sound synthesis for the twin and for tests.
pub mod synth {
    use super::SAMPLE_RATE;
    use kale_core::event::AcousticClass;
    use rand::{RngExt, SeedableRng};
    use rand_chacha::ChaCha8Rng;
    use std::f64::consts::TAU;

    /// Two seconds of the given sound over room noise. `gain` scales the sound, `noise` the room.
    pub fn render(class: AcousticClass, seed: u64, gain: f64, noise: f64) -> Vec<i16> {
        let mut rng = ChaCha8Rng::seed_from_u64(seed);
        let n = SAMPLE_RATE as usize * 2;
        let rate = f64::from(SAMPLE_RATE);
        let mut out = vec![0f64; n];
        let start = rng.random_range(2_000..6_000usize);
        match class {
            AcousticClass::GlassBreak => {
                // The crack, then dozens of ringing shards.
                for i in 0..(rate * 0.03) as usize {
                    out[start + i] += rng.random_range(-1.0..1.0) * (1.0 - i as f64 / (rate * 0.03)) * 0.9;
                }
                for _ in 0..45 {
                    let at = start + rng.random_range(0..(rate * 0.35) as usize);
                    let (hz, amp, life) = (
                        rng.random_range(3_800.0..7_400.0),
                        rng.random_range(0.08..0.35),
                        rng.random_range(0.02..0.09),
                    );
                    for i in 0..((life * 5.0 * rate) as usize).min(n - at) {
                        let t = i as f64 / rate;
                        out[at + i] += amp * (TAU * hz * t).sin() * (-t / life).exp();
                    }
                }
            }
            AcousticClass::Impact => {
                for kick in 0..rng.random_range(1..3usize) {
                    let at = start + kick * (rate * 0.7) as usize;
                    let hz = rng.random_range(55.0..130.0);
                    for i in 0..((0.35 * rate) as usize).min(n - at) {
                        let t = i as f64 / rate;
                        out[at + i] += (TAU * hz * t).sin() * (-t / 0.06).exp()
                            + 0.4 * (TAU * hz * 2.3 * t).sin() * (-t / 0.035).exp()
                            + 0.12 * rng.random_range(-1.0..1.0) * (-t / 0.008).exp();
                    }
                }
            }
            AcousticClass::SmokeAlarm => {
                let hz = rng.random_range(2_950.0..3_450.0);
                for (i, s) in out.iter_mut().enumerate() {
                    let t = i as f64 / rate;
                    if t % 1.0 < 0.5 {
                        *s += 0.6 * (TAU * hz * t).sin();
                    }
                }
            }
            AcousticClass::DogBark => {
                let pitch = rng.random_range(420.0..720.0);
                for bark in 0..4 {
                    let at = start + bark * (rate * rng.random_range(0.36..0.44)) as usize;
                    for i in 0..((0.17 * rate) as usize).min(n.saturating_sub(at)) {
                        let t = i as f64 / rate;
                        let envelope = (t / 0.008).min(1.0) * (-t / 0.055).exp();
                        let glide = pitch * (1.0 + 0.25 * (-t / 0.05).exp());
                        out[at + i] += envelope
                            * (1..=4)
                                .map(|h| (TAU * glide * f64::from(h) * t).sin() / f64::from(h))
                                .sum::<f64>()
                            * 0.6;
                    }
                }
            }
            AcousticClass::Speech => {
                let pitch = rng.random_range(110.0..210.0);
                let mut phase = 0.0;
                for (i, s) in out.iter_mut().enumerate() {
                    let t = i as f64 / rate;
                    phase += TAU * pitch * (1.0 + 0.08 * (TAU * 1.7 * t).sin()) / rate;
                    let syllable = (0.5 - 0.5 * (TAU * 3.6 * t).cos()).powf(0.6);
                    let formant = 550.0 + 350.0 * (TAU * 1.3 * t).sin();
                    let voice: f64 = (1..=14)
                        .map(|h| {
                            let f = pitch * f64::from(h);
                            (phase * f64::from(h)).sin() * (-((f - formant) / 420.0).powi(2)).exp()
                        })
                        .sum();
                    *s += 0.22 * syllable * voice;
                }
            }
            AcousticClass::Ambient => {}
        }
        let mut hum = 0.0;
        out.iter()
            .map(|s| {
                hum = hum * 0.97 + rng.random_range(-1.0..1.0) * 0.03;
                let room = noise * (hum * 2.0 + rng.random_range(-0.3..0.3));
                ((s * gain + room).clamp(-1.0, 1.0) * 32_000.0) as i16
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn synthetic_sounds_are_told_apart_across_seeds_and_levels() {
        let classifier = AcousticClassifier::default();
        use AcousticClass::*;
        for class in [GlassBreak, Impact, SmokeAlarm, DogBark, Speech, Ambient] {
            let mut right = 0;
            for seed in 0..60 {
                let gain = 0.35 + (seed % 6) as f64 * 0.12;
                let v = classifier.classify(&synth::render(class, seed, gain, 0.01)).unwrap();
                right += u32::from(v.class == class);
                // Confusing everyday noise with a break-in is the expensive mistake.
                if matches!(class, DogBark | Speech | Ambient | SmokeAlarm) {
                    assert!(!matches!(v.class, GlassBreak | Impact), "{class:?} seed {seed}: {v:?}");
                }
            }
            assert!(right >= 54, "{class:?}: {right}/60");
        }
    }

    #[test]
    fn short_or_silent_input_is_handled() {
        let classifier = AcousticClassifier::default();
        assert!(classifier.classify(&[0; 100]).is_none());
        assert_eq!(classifier.classify(&[0; 16_000]).unwrap().class, AcousticClass::Ambient);
        assert!(classifier.classify(&[i16::MIN; 16_000]).is_some());
    }
}
