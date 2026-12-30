//! Silhouette classifier running on tract, a pure Rust ONNX engine. No GPU, no native libraries.

use kale_core::event::ObjectLabel;
use std::{io::Cursor, path::Path, sync::Arc};
use tract_onnx::prelude::*;

/// Input patch side in pixels.
pub const SIDE: usize = 32;
/// Output order of the network.
pub const LABELS: [ObjectLabel; 5] = [
    ObjectLabel::Person,
    ObjectLabel::PersonWithPackage,
    ObjectLabel::Vehicle,
    ObjectLabel::Animal,
    ObjectLabel::Noise,
];
const BUILTIN: &[u8] = include_bytes!("../../models/silhouette.onnx");

pub type Scores = [f32; LABELS.len()];

#[derive(Debug, thiserror::Error)]
#[error("vision model: {0}")]
pub struct ModelError(String);

impl From<TractError> for ModelError {
    fn from(e: TractError) -> Self {
        Self(format!("{e:#}"))
    }
}

#[derive(Clone)]
pub struct Classifier {
    model: Arc<TypedRunnableModel>,
}

impl Classifier {
    /// The model shipped with KALE, trained on synthetic silhouettes.
    pub fn builtin() -> Result<Self, ModelError> {
        Self::from_bytes(BUILTIN)
    }

    /// Any ONNX model with input `1x1x32x32` and five class scores in the order of [`LABELS`].
    pub fn from_file(path: &Path) -> Result<Self, ModelError> {
        Self::from_bytes(&std::fs::read(path).map_err(|e| ModelError(format!("{}: {e}", path.display())))?)
    }

    fn from_bytes(bytes: &[u8]) -> Result<Self, ModelError> {
        let model = tract_onnx::onnx()
            .model_for_read(&mut Cursor::new(bytes))?
            .with_input_fact(0, f32::fact([1, 1, SIDE, SIDE]).into())?
            .into_optimized()?
            .into_runnable()?;
        let classifier = Self { model };
        // Fail at start-up rather than on the first burglar.
        classifier.classify(&[0.0; SIDE * SIDE])?;
        Ok(classifier)
    }

    /// Class probabilities for a silhouette patch.
    pub fn classify(&self, patch: &[f32]) -> Result<Scores, ModelError> {
        let input = Tensor::from_shape(&[1, 1, SIDE, SIDE], patch)?;
        let output = self.model.run(tvec!(input.into()))?;
        let logits = output[0].to_plain_array_view::<f32>()?;
        if logits.len() != LABELS.len() {
            return Err(ModelError(format!("expected {} class scores, got {}", LABELS.len(), logits.len())));
        }
        let peak = logits.iter().copied().fold(f32::NEG_INFINITY, f32::max);
        let mut out = [0.0; LABELS.len()];
        for (slot, v) in out.iter_mut().zip(logits.iter()) {
            *slot = (v - peak).exp();
        }
        let sum: f32 = out.iter().sum();
        out.iter_mut().for_each(|v| *v /= sum);
        Ok(out)
    }
}
