use image::{ExtendedColorType, ImageFormat, ImageReader, codecs::jpeg::JpegEncoder, metadata::Orientation};
use serde::{Deserialize, Serialize};
use std::io::Cursor;

/// Axis-aligned box in pixels.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Rect {
    pub x: f32,
    pub y: f32,
    pub w: f32,
    pub h: f32,
}

impl Rect {
    pub const fn new(x: f32, y: f32, w: f32, h: f32) -> Self {
        Self { x, y, w, h }
    }
    pub fn center(&self) -> (f32, f32) {
        (self.x + self.w / 2.0, self.y + self.h / 2.0)
    }
    pub fn area(&self) -> f32 {
        self.w.max(0.0) * self.h.max(0.0)
    }
    pub fn intersection(&self, o: &Rect) -> f32 {
        let w = (self.x + self.w).min(o.x + o.w) - self.x.max(o.x);
        let h = (self.y + self.h).min(o.y + o.h) - self.y.max(o.y);
        w.max(0.0) * h.max(0.0)
    }
    pub fn iou(&self, o: &Rect) -> f32 {
        let shared = self.intersection(o);
        shared / (self.area() + o.area() - shared).max(1.0)
    }
    pub fn scaled(&self, sx: f32, sy: f32) -> Self {
        Self { x: self.x * sx, y: self.y * sy, w: self.w * sx, h: self.h * sy }
    }
    pub fn grown(&self, by: f32) -> Self {
        Self { x: self.x - by, y: self.y - by, w: self.w + 2.0 * by, h: self.h + 2.0 * by }
    }
}

/// An 8-bit image, grey or RGB.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    width: usize,
    height: usize,
    channels: usize,
    data: Vec<u8>,
}

#[derive(Debug, thiserror::Error)]
pub enum FrameError {
    #[error("pixel buffer does not match {width}x{height}")]
    Size { width: usize, height: usize },
    #[error(transparent)]
    Codec(#[from] image::ImageError),
}

/// Refuse absurd dimensions from untrusted streams before allocating.
const MAX_SIDE: usize = 8_192;

impl Frame {
    pub fn grey(width: usize, height: usize, data: Vec<u8>) -> Result<Self, FrameError> {
        Self::new(width, height, 1, data)
    }
    pub fn rgb(width: usize, height: usize, data: Vec<u8>) -> Result<Self, FrameError> {
        Self::new(width, height, 3, data)
    }
    fn new(width: usize, height: usize, channels: usize, data: Vec<u8>) -> Result<Self, FrameError> {
        let sane = (1..=MAX_SIDE).contains(&width) && (1..=MAX_SIDE).contains(&height);
        if sane && data.len() == width * height * channels {
            Ok(Self { width, height, channels, data })
        } else {
            Err(FrameError::Size { width, height })
        }
    }

    pub fn width(&self) -> usize {
        self.width
    }
    pub fn height(&self) -> usize {
        self.height
    }
    pub fn data(&self) -> &[u8] {
        &self.data
    }

    fn luma_at(&self, x: usize, y: usize) -> u8 {
        let at = (y * self.width + x) * self.channels;
        if self.channels == 1 {
            self.data[at]
        } else {
            let [r, g, b] = [self.data[at], self.data[at + 1], self.data[at + 2]].map(u32::from);
            ((r * 77 + g * 150 + b * 29) >> 8) as u8
        }
    }

    /// Grey copy at the given size, averaging source pixels so that noise shrinks with the image.
    pub fn analysis_copy(&self, width: usize, height: usize) -> Vec<u8> {
        if self.channels == 1 && (self.width, self.height) == (width, height) {
            return self.data.clone();
        }
        let mut out = Vec::with_capacity(width * height);
        for y in 0..height {
            let (y0, y1) = (y * self.height / height, ((y + 1) * self.height).div_ceil(height));
            for x in 0..width {
                let (x0, x1) = (x * self.width / width, ((x + 1) * self.width).div_ceil(width));
                // At most 4x4 samples per output pixel keeps 4K streams affordable.
                let (sy, sx) = ((y1 - y0).div_ceil(4), (x1 - x0).div_ceil(4));
                let (mut sum, mut n) = (0u32, 0u32);
                for yy in (y0..y1).step_by(sy.max(1)) {
                    for xx in (x0..x1).step_by(sx.max(1)) {
                        sum += u32::from(self.luma_at(xx, yy));
                        n += 1;
                    }
                }
                out.push((sum / n.max(1)) as u8);
            }
        }
        out
    }

    /// Scaled copy no wider than `max_width`, keeping the proportions.
    pub fn fit(&self, max_width: usize) -> Self {
        if self.width <= max_width || max_width == 0 {
            return self.clone();
        }
        let (width, height) = (max_width, (self.height * max_width / self.width).max(1));
        let mut data = Vec::with_capacity(width * height * self.channels);
        for y in 0..height {
            let (y0, y1) = (y * self.height / height, ((y + 1) * self.height).div_ceil(height));
            for x in 0..width {
                let (x0, x1) = (x * self.width / width, ((x + 1) * self.width).div_ceil(width));
                for c in 0..self.channels {
                    let samples = (y0..y1)
                        .flat_map(|yy| (x0..x1).map(move |xx| (yy * self.width + xx) * self.channels + c));
                    let sum: u32 = samples.map(|at| u32::from(self.data[at])).sum();
                    data.push((sum / ((y1 - y0) * (x1 - x0)) as u32) as u8);
                }
            }
        }
        Self { width, height, channels: self.channels, data }
    }

    pub fn to_jpeg(&self, quality: u8) -> Result<Vec<u8>, FrameError> {
        let mut out = Cursor::new(Vec::new());
        let color = if self.channels == 1 { ExtendedColorType::L8 } else { ExtendedColorType::Rgb8 };
        JpegEncoder::new_with_quality(&mut out, quality).encode(
            &self.data,
            self.width as u32,
            self.height as u32,
            color,
        )?;
        Ok(out.into_inner())
    }

    pub fn from_jpeg(bytes: &[u8]) -> Result<Self, FrameError> {
        let mut reader = ImageReader::with_format(Cursor::new(bytes), ImageFormat::Jpeg);
        let mut limits = image::Limits::default();
        limits.max_image_width = Some(MAX_SIDE as u32);
        limits.max_image_height = Some(MAX_SIDE as u32);
        reader.limits(limits);
        let mut decoded = reader.decode()?;
        decoded.apply_orientation(Orientation::NoTransforms);
        let (w, h) = (decoded.width() as usize, decoded.height() as usize);
        if decoded.color().has_color() {
            Self::rgb(w, h, decoded.into_rgb8().into_raw())
        } else {
            Self::grey(w, h, decoded.into_luma8().into_raw())
        }
    }

    fn clamp(&self, r: &Rect) -> (usize, usize, usize, usize) {
        let limit = |v: f32, max: usize| (v.max(0.0) as usize).min(max);
        (
            limit(r.x, self.width),
            limit(r.y, self.height),
            limit(r.x + r.w, self.width),
            limit(r.y + r.h, self.height),
        )
    }

    /// Replaces an area with large flat blocks. Irreversible, unlike blurring.
    pub fn pixelate(&mut self, area: &Rect, block: usize) {
        let (x0, y0, x1, y1) = self.clamp(area);
        for by in (y0..y1).step_by(block.max(1)) {
            for bx in (x0..x1).step_by(block.max(1)) {
                let (ex, ey) = ((bx + block).min(x1), (by + block).min(y1));
                for c in 0..self.channels {
                    let index = |x: usize, y: usize| (y * self.width + x) * self.channels + c;
                    let count = ((ex - bx) * (ey - by)) as u32;
                    let sum: u32 = (by..ey)
                        .flat_map(|y| (bx..ex).map(move |x| (x, y)))
                        .map(|(x, y)| u32::from(self.data[index(x, y)]))
                        .sum();
                    // Quantised, so neighbouring blocks cannot be averaged back into detail.
                    let value = ((sum / count.max(1)) / 24 * 24) as u8;
                    for y in by..ey {
                        for x in bx..ex {
                            let at = index(x, y);
                            self.data[at] = value;
                        }
                    }
                }
            }
        }
    }

    pub fn blackout(&mut self, area: &Rect) {
        let (x0, y0, x1, y1) = self.clamp(area);
        for y in y0..y1 {
            let row = y * self.width;
            self.data[(row + x0) * self.channels..(row + x1) * self.channels].fill(0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jpeg_round_trip_and_resampling() {
        let data: Vec<u8> = (0..64 * 48).map(|i| (i % 64 * 4) as u8).collect();
        let frame = Frame::grey(64, 48, data).unwrap();
        let back = Frame::from_jpeg(&frame.to_jpeg(95).unwrap()).unwrap();
        assert_eq!((back.width(), back.height()), (64, 48));
        let worst = frame.data().iter().zip(back.data()).map(|(a, b)| a.abs_diff(*b)).max().unwrap();
        assert!(worst < 12, "{worst}");
        let small = frame.analysis_copy(16, 12);
        assert_eq!(small.len(), 16 * 12);
        assert!(small[0] < small[15]);
        let fitted = Frame::rgb(200, 100, vec![90; 200 * 100 * 3]).unwrap().fit(50);
        assert_eq!(
            (fitted.width(), fitted.height(), fitted.data()),
            (50, 25, vec![90; 50 * 25 * 3].as_slice())
        );
        assert!(Frame::from_jpeg(b"not a jpeg").is_err());
        assert!(Frame::grey(10, 10, vec![0; 99]).is_err());
        assert!(Frame::rgb(0, 10, vec![]).is_err());
    }

    #[test]
    fn masks_destroy_detail_only_inside_the_area() {
        let noise: Vec<u8> = (0..100 * 100 * 3).map(|i| ((i * 7919) % 251) as u8).collect();
        let original = Frame::rgb(100, 100, noise).unwrap();
        let mut masked = original.clone();
        masked.pixelate(&Rect::new(20.0, 20.0, 40.0, 40.0), 20);
        let at = |f: &Frame, x: usize, y: usize| f.data()[(y * 100 + x) * 3];
        assert_eq!(at(&masked, 5, 5), at(&original, 5, 5));
        let distinct: std::collections::BTreeSet<u8> =
            (20..60).flat_map(|y| (20..60).map(move |x| (x, y))).map(|(x, y)| at(&masked, x, y)).collect();
        assert!(distinct.len() <= 4);
        masked.blackout(&Rect::new(-50.0, 90.0, 500.0, 500.0));
        assert_eq!(at(&masked, 99, 99), 0);
        assert_eq!(at(&masked, 0, 90), 0);
        assert_eq!(at(&masked, 0, 89), at(&original, 0, 89));
    }
}
