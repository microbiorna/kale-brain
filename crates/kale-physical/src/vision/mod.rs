//! CPU-only local vision: motion pre-filter, tracker, silhouette classifier (ONNX) and an
//! explainable situation reasoner, with an optional local vision-language model as second opinion.

pub mod classify;
pub mod frame;
pub mod motion;
pub mod pipeline;
pub mod situation;
pub mod synth;
pub mod track;
pub mod vlm;

pub use classify::Classifier;
pub use frame::{Frame, Rect};
pub use pipeline::{CameraSetup, Finding, VisionPipeline};
