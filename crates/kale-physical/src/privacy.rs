//! Privacy Shield: what a camera may show and store, given who is home.
//!
//! The rule of the house: people at home are not filmed. Indoor cameras go dark, outdoor cameras
//! keep watching but people are reduced to coarse blocks. Only an active critical incident breaks
//! the glass, and doing so is itself recorded in the ledger.

use crate::vision::{Frame, Rect};
use kale_core::{Device, DeviceRegistry};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Disposition {
    Clear,
    MaskPeople,
    /// No image leaves the analysis step.
    Blackout,
}

pub fn disposition(
    device: &Device,
    registry: &DeviceRegistry,
    shield: bool,
    break_glass: bool,
) -> Disposition {
    match (shield && !break_glass, registry.is_indoor(device)) {
        (false, _) => Disposition::Clear,
        (true, true) => Disposition::Blackout,
        (true, false) => Disposition::MaskPeople,
    }
}

/// Applies the policy. Returns `None` when nothing may be shown. `people` and `zones` are
/// fractions of the image. Private zones are blacked out in every mode.
pub fn apply(frame: &Frame, disposition: Disposition, people: &[Rect], zones: &[Rect]) -> Option<Frame> {
    if disposition == Disposition::Blackout {
        return None;
    }
    let mut out = frame.clone();
    let (w, h) = (frame.width() as f32, frame.height() as f32);
    if disposition == Disposition::MaskPeople {
        let block = (frame.width() / 20).max(8);
        for person in people {
            // Detection boxes lag behind movement, so cover some margin.
            out.pixelate(&person.scaled(w, h).grown(w * 0.02), block);
        }
    }
    for zone in zones {
        out.blackout(&zone.scaled(w, h));
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use kale_core::{DeviceClass, LocalizedText, Zone, ZoneKind};

    #[test]
    fn indoor_cameras_go_dark_and_outdoor_cameras_mask_people() {
        let camera = |id: &str, zone: &str| {
            let mut d = Device::new(id, LocalizedText::same(id), DeviceClass::IpCamera);
            d.zone = Some(zone.into());
            d
        };
        let zone = |id: &str, kind| Zone {
            id: id.into(),
            name: LocalizedText::same(id),
            kind,
            polygon: vec![],
            passages: vec![],
        };
        let (inside, outside) = (camera("in", "room"), camera("out", "garden"));
        let registry = DeviceRegistry::new(
            [inside.clone(), outside.clone()],
            [zone("room", ZoneKind::Indoor), zone("garden", ZoneKind::Outdoor)],
        );
        assert_eq!(disposition(&inside, &registry, true, false), Disposition::Blackout);
        assert_eq!(disposition(&outside, &registry, true, false), Disposition::MaskPeople);
        assert_eq!(disposition(&inside, &registry, true, true), Disposition::Clear);
        assert_eq!(disposition(&inside, &registry, false, false), Disposition::Clear);

        let noise: Vec<u8> = (0..320 * 180).map(|i| ((i * 7919) % 251) as u8).collect();
        let frame = Frame::grey(320, 180, noise).unwrap();
        assert!(apply(&frame, Disposition::Blackout, &[], &[]).is_none());
        let person = Rect::new(0.4, 0.2, 0.1, 0.5);
        let neighbour = Rect::new(0.0, 0.0, 0.2, 0.2);
        let masked = apply(&frame, Disposition::MaskPeople, &[person], &[neighbour]).unwrap();
        let at = |f: &Frame, x: usize, y: usize| f.data()[y * 320 + x];
        assert_eq!(at(&masked, 10, 10), 0);
        assert_ne!(at(&masked, 144, 72), at(&frame, 144, 72));
        assert_eq!(at(&masked, 300, 170), at(&frame, 300, 170));
        assert_eq!(
            at(&apply(&frame, Disposition::Clear, &[person], &[neighbour]).unwrap(), 10, 10),
            0,
            "private zones always apply"
        );
    }
}
