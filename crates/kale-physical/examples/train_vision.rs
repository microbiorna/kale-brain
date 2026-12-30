//! Trains the silhouette classifier and writes `models/silhouette.onnx`.
//!
//!   cargo run --release -p kale-physical --example train_vision
//!
//! Examples are rendered by the synthetic camera and cut out by the real motion detector, so the
//! network learns from exactly the kind of input it will see. Everything is seeded: the same
//! source produces the same model.

use kale_physical::vision::{
    classify::{LABELS, SIDE},
    motion::{HEIGHT, MotionDetector, WIDTH},
    synth::{Actor, Pose, Scene},
};
use prost::Message;
use rand::{RngExt, SeedableRng, seq::SliceRandom};
use rand_chacha::ChaCha8Rng;
use tract_onnx::pb;

const CLASSES: usize = LABELS.len();
type Example = (Vec<f32>, usize);

fn actor(rng: &mut ChaCha8Rng, class: usize, x: f32, scale: f32, phase: f32) -> Actor {
    let pose = match rng.random_range(0..10) {
        0..=4 => Pose::Walking,
        5..=6 => Pose::Standing,
        _ => Pose::Crouching,
    };
    match class {
        0 => Actor::Person { x, scale, pose, phase, package: false },
        1 => Actor::Person {
            x,
            scale,
            pose: if pose == Pose::Crouching { Pose::Standing } else { pose },
            phase,
            package: true,
        },
        2 => Actor::Vehicle { x, scale },
        _ => Actor::Animal { x, scale, phase },
    }
}

fn example(rng: &mut ChaCha8Rng, class: usize) -> Option<Example> {
    let mut scene = Scene::quiet(rng.random_range(0.0..1.0));
    scene.noise = rng.random_range(1.5..6.0);
    scene.wind = rng.random_range(0.0..0.5);
    let mut detector = MotionDetector::default();
    for i in 0..18 {
        scene.time = i as f32 * 0.25;
        detector.process(scene.render(rng).data());
    }
    if class == 4 {
        // Things that move but are not objects: gusts, light patches, insects on the lens.
        scene.wind = rng.random_range(0.9..2.4);
        scene.flash = rng.random_range(-0.4..0.4);
        scene.time += rng.random_range(0.6..2.5);
    } else {
        let scale = match class {
            2 => rng.random_range(0.75..1.25),
            3 => rng.random_range(0.6..1.3),
            _ => rng.random_range(0.78..1.22),
        };
        let phase = rng.random_range(0.0..std::f32::consts::TAU);
        let x = rng.random_range(30.0..290.0);
        scene.actors = vec![actor(rng, class, x, scale, phase)];
    }
    let mut frame = scene.render(rng);
    if class == 4 && rng.random_bool(0.6) {
        let mut data = frame.data().to_vec();
        let (cx, cy) = (rng.random_range(20.0..300.0f32), rng.random_range(20.0..160.0f32));
        let (rx, ry) = (rng.random_range(6.0..46.0f32), rng.random_range(5.0..30.0f32));
        let lift = rng.random_range(24.0..90.0f32) * if rng.random_bool(0.8) { 1.0 } else { -1.0 };
        for y in 0..HEIGHT {
            for x in 0..WIDTH {
                let d = ((x as f32 - cx) / rx).powi(2) + ((y as f32 - cy) / ry).powi(2);
                let v = &mut data[y * WIDTH + x];
                *v = (f32::from(*v) + lift * (-d).exp()).clamp(0.0, 255.0) as u8;
            }
        }
        frame = kale_physical::vision::Frame::grey(WIDTH, HEIGHT, data).expect("size");
    }
    let blob = detector.process(frame.data()).blobs.into_iter().next()?;
    Some((detector.silhouette(&blob.rect, SIDE), class))
}

fn dataset(count: usize, seed: u64) -> Vec<Example> {
    let workers = std::thread::available_parallelism().map_or(4, usize::from);
    std::thread::scope(|s| {
        let handles: Vec<_> = (0..workers)
            .map(|w| {
                s.spawn(move || {
                    let mut rng = ChaCha8Rng::seed_from_u64(seed * 1000 + w as u64);
                    let mut out = Vec::new();
                    let mut class = w;
                    while out.len() < count / workers {
                        class += 1;
                        out.extend(example(&mut rng, class % CLASSES));
                    }
                    out
                })
            })
            .collect();
        handles.into_iter().flat_map(|h| h.join().expect("worker")).collect()
    })
}

/// Parameters with Adam state.
struct Param {
    v: Vec<f32>,
    m: Vec<f32>,
    s: Vec<f32>,
}

impl Param {
    fn new(n: usize, scale: f32, rng: &mut ChaCha8Rng) -> Self {
        let v = (0..n).map(|_| (rng.random::<f32>() + rng.random::<f32>() - 1.0) * scale * 1.6).collect();
        Self { v, m: vec![0.0; n], s: vec![0.0; n] }
    }
    fn step(&mut self, g: &[f32], lr: f32, t: i32) {
        let (c1, c2) = (1.0 - 0.9f32.powi(t), 1.0 - 0.999f32.powi(t));
        for i in 0..self.v.len() {
            self.m[i] = 0.9 * self.m[i] + 0.1 * g[i];
            self.s[i] = 0.999 * self.s[i] + 0.001 * g[i] * g[i];
            self.v[i] -= lr * (self.m[i] / c1) / ((self.s[i] / c2).sqrt() + 1e-8);
        }
    }
}

const CHANNELS: [usize; 4] = [1, 8, 16, 24];
const HIDDEN: usize = 48;
const FLAT: usize = CHANNELS[3] * 4 * 4;

struct Net {
    /// Weight and bias of three convolutions and two dense layers.
    p: Vec<Param>,
}

struct Cache {
    /// Activations before each convolution, after ReLU and pooling.
    maps: Vec<Vec<f32>>,
    relu: Vec<Vec<f32>>,
    pick: Vec<Vec<usize>>,
    hidden: Vec<f32>,
    logits: Vec<f32>,
}

impl Net {
    fn new(rng: &mut ChaCha8Rng) -> Self {
        let mut p = Vec::new();
        for l in 0..3 {
            let (i, o) = (CHANNELS[l], CHANNELS[l + 1]);
            p.push(Param::new(o * i * 9, (2.0 / (i * 9) as f32).sqrt(), rng));
            p.push(Param::new(o, 0.0, rng));
        }
        for (i, o) in [(FLAT, HIDDEN), (HIDDEN, CLASSES)] {
            p.push(Param::new(i * o, (2.0 / i as f32).sqrt(), rng));
            p.push(Param::new(o, 0.0, rng));
        }
        Self { p }
    }

    fn forward(&self, x: &[f32]) -> Cache {
        let mut c =
            Cache { maps: vec![x.to_vec()], relu: vec![], pick: vec![], hidden: vec![], logits: vec![] };
        let mut side = SIDE;
        for l in 0..3 {
            let (ci, co) = (CHANNELS[l], CHANNELS[l + 1]);
            let (w, b) = (&self.p[l * 2].v, &self.p[l * 2 + 1].v);
            let input = &c.maps[l];
            let mut out = vec![0f32; co * side * side];
            for o in 0..co {
                for y in 0..side {
                    for x in 0..side {
                        let mut sum = b[o];
                        for i in 0..ci {
                            for k in 0..9 {
                                let (yy, xx) = ((y + k / 3).wrapping_sub(1), (x + k % 3).wrapping_sub(1));
                                if yy < side && xx < side {
                                    sum += w[(o * ci + i) * 9 + k] * input[(i * side + yy) * side + xx];
                                }
                            }
                        }
                        out[(o * side + y) * side + x] = sum.max(0.0);
                    }
                }
            }
            let half = side / 2;
            let mut pooled = vec![0f32; co * half * half];
            let mut pick = vec![0usize; pooled.len()];
            for o in 0..co {
                for y in 0..half {
                    for x in 0..half {
                        let base = (o * side + 2 * y) * side + 2 * x;
                        let best = [base, base + 1, base + side, base + side + 1]
                            .into_iter()
                            .max_by(|a, b| out[*a].total_cmp(&out[*b]))
                            .expect("four");
                        pooled[(o * half + y) * half + x] = out[best];
                        pick[(o * half + y) * half + x] = best;
                    }
                }
            }
            c.relu.push(out);
            c.pick.push(pick);
            c.maps.push(pooled);
            side = half;
        }
        let dense = |x: &[f32], w: &[f32], b: &[f32]| -> Vec<f32> {
            b.iter()
                .enumerate()
                .map(|(o, b)| b + x.iter().zip(&w[o * x.len()..]).map(|(a, w)| a * w).sum::<f32>())
                .collect()
        };
        c.hidden = dense(&c.maps[3], &self.p[6].v, &self.p[7].v).into_iter().map(|v| v.max(0.0)).collect();
        c.logits = dense(&c.hidden, &self.p[8].v, &self.p[9].v);
        c
    }

    fn backward(&self, c: &Cache, label: usize, g: &mut [Vec<f32>]) -> f32 {
        let peak = c.logits.iter().copied().fold(f32::MIN, f32::max);
        let e: Vec<f32> = c.logits.iter().map(|v| (v - peak).exp()).collect();
        let sum: f32 = e.iter().sum();
        let mut d: Vec<f32> = e.iter().map(|v| v / sum).collect();
        let loss = -d[label].max(1e-9).ln();
        d[label] -= 1.0;
        let mut dense_back = |d: &[f32], x: &[f32], at: usize, mask: bool| -> Vec<f32> {
            let mut dx = vec![0f32; x.len()];
            for (o, dv) in d.iter().enumerate() {
                g[at + 1][o] += dv;
                for i in 0..x.len() {
                    g[at][o * x.len() + i] += dv * x[i];
                    dx[i] += dv * self.p[at].v[o * x.len() + i];
                }
            }
            if mask {
                dx.iter_mut().zip(x).for_each(|(d, x)| {
                    if *x <= 0.0 {
                        *d = 0.0
                    }
                });
            }
            dx
        };
        let d = dense_back(&d, &c.hidden, 8, true);
        let mut d = dense_back(&d, &c.maps[3], 6, false);
        for l in (0..3).rev() {
            let (ci, co, side) = (CHANNELS[l], CHANNELS[l + 1], SIDE >> l);
            let mut full = vec![0f32; co * side * side];
            for (at, dv) in c.pick[l].iter().zip(&d) {
                if c.relu[l][*at] > 0.0 {
                    full[*at] += dv;
                }
            }
            let (w, input) = (&self.p[l * 2].v, &c.maps[l]);
            let mut dx = vec![0f32; ci * side * side];
            for o in 0..co {
                for y in 0..side {
                    for x in 0..side {
                        let dv = full[(o * side + y) * side + x];
                        if dv == 0.0 {
                            continue;
                        }
                        g[l * 2 + 1][o] += dv;
                        for i in 0..ci {
                            for k in 0..9 {
                                let (yy, xx) = ((y + k / 3).wrapping_sub(1), (x + k % 3).wrapping_sub(1));
                                if yy < side && xx < side {
                                    let at = (i * side + yy) * side + xx;
                                    g[l * 2][(o * ci + i) * 9 + k] += dv * input[at];
                                    dx[at] += dv * w[(o * ci + i) * 9 + k];
                                }
                            }
                        }
                    }
                }
            }
            d = dx;
        }
        loss
    }

    fn onnx(&self) -> Vec<u8> {
        let tensor = |name: &str, dims: &[usize], data: &[f32]| pb::TensorProto {
            name: name.into(),
            dims: dims.iter().map(|d| *d as i64).collect(),
            data_type: 1,
            raw_data: data.iter().flat_map(|v| v.to_le_bytes()).collect(),
            ..Default::default()
        };
        let value = |name: &str, dims: &[usize]| pb::ValueInfoProto {
            name: name.into(),
            r#type: Some(pb::TypeProto {
                value: Some(pb::type_proto::Value::TensorType(pb::type_proto::Tensor {
                    elem_type: 1,
                    shape: Some(pb::TensorShapeProto {
                        dim: dims
                            .iter()
                            .map(|d| pb::tensor_shape_proto::Dimension {
                                value: Some(pb::tensor_shape_proto::dimension::Value::DimValue(*d as i64)),
                                ..Default::default()
                            })
                            .collect(),
                    }),
                })),
                ..Default::default()
            }),
            ..Default::default()
        };
        let ints = |name: &str, v: &[i64]| pb::AttributeProto {
            name: name.into(),
            r#type: 7,
            ints: v.to_vec(),
            ..Default::default()
        };
        let int = |name: &str, v: i64| pb::AttributeProto {
            name: name.into(),
            r#type: 2,
            i: v,
            ..Default::default()
        };
        let node =
            |op: &str, input: &[&str], output: &str, attribute: Vec<pb::AttributeProto>| pb::NodeProto {
                op_type: op.into(),
                name: format!("{op}_{output}"),
                input: input.iter().map(|s| (*s).into()).collect(),
                output: vec![output.into()],
                attribute,
                ..Default::default()
            };
        let mut nodes = Vec::new();
        let mut init = Vec::new();
        let mut from = "silhouette".to_owned();
        for l in 0..3 {
            let (w, b) = (format!("w{l}"), format!("b{l}"));
            init.push(tensor(&w, &[CHANNELS[l + 1], CHANNELS[l], 3, 3], &self.p[l * 2].v));
            init.push(tensor(&b, &[CHANNELS[l + 1]], &self.p[l * 2 + 1].v));
            let (conv, relu, pool) = (format!("conv{l}"), format!("relu{l}"), format!("pool{l}"));
            nodes.push(node(
                "Conv",
                &[&from, &w, &b],
                &conv,
                vec![ints("kernel_shape", &[3, 3]), ints("pads", &[1, 1, 1, 1]), ints("strides", &[1, 1])],
            ));
            nodes.push(node("Relu", &[&conv], &relu, vec![]));
            nodes.push(node(
                "MaxPool",
                &[&relu],
                &pool,
                vec![ints("kernel_shape", &[2, 2]), ints("strides", &[2, 2])],
            ));
            from = pool;
        }
        nodes.push(node("Flatten", &[&from], "flat", vec![int("axis", 1)]));
        init.push(tensor("w3", &[HIDDEN, FLAT], &self.p[6].v));
        init.push(tensor("b3", &[HIDDEN], &self.p[7].v));
        init.push(tensor("w4", &[CLASSES, HIDDEN], &self.p[8].v));
        init.push(tensor("b4", &[CLASSES], &self.p[9].v));
        nodes.push(node("Gemm", &["flat", "w3", "b3"], "dense", vec![int("transB", 1)]));
        nodes.push(node("Relu", &["dense"], "active", vec![]));
        nodes.push(node("Gemm", &["active", "w4", "b4"], "scores", vec![int("transB", 1)]));
        pb::ModelProto {
            ir_version: 8,
            producer_name: "kale-brain train_vision".into(),
            opset_import: vec![pb::OperatorSetIdProto { domain: String::new(), version: 13 }],
            graph: Some(pb::GraphProto {
                name: "silhouette".into(),
                node: nodes,
                initializer: init,
                input: vec![value("silhouette", &[1, 1, SIDE, SIDE])],
                output: vec![value("scores", &[1, CLASSES])],
                ..Default::default()
            }),
            ..Default::default()
        }
        .encode_to_vec()
    }
}

fn evaluate(net: &Net, data: &[Example]) -> (f64, [[u32; CLASSES]; CLASSES]) {
    let mut matrix = [[0u32; CLASSES]; CLASSES];
    for (x, label) in data {
        let logits = net.forward(x).logits;
        let best = (0..CLASSES).max_by(|a, b| logits[*a].total_cmp(&logits[*b])).expect("classes");
        matrix[*label][best] += 1;
    }
    let right: u32 = (0..CLASSES).map(|i| matrix[i][i]).sum();
    (f64::from(right) / data.len() as f64, matrix)
}

fn main() {
    let started = std::time::Instant::now();
    let mut train = dataset(20_000, 1);
    let test = dataset(4_000, 2);
    println!("{} training and {} test examples in {:.1?}", train.len(), test.len(), started.elapsed());
    let mut rng = ChaCha8Rng::seed_from_u64(7);
    let mut net = Net::new(&mut rng);
    let workers = std::thread::available_parallelism().map_or(4, usize::from);
    let (batch, epochs) = (96, 14);
    let mut t = 0;
    for epoch in 1..=epochs {
        train.shuffle(&mut rng);
        let lr = 0.0015 * (1.0 - (epoch - 1) as f32 / epochs as f32).max(0.08);
        let mut loss = 0.0;
        for part in train.chunks(batch) {
            t += 1;
            let shared = &net;
            let results: Vec<(f32, Vec<Vec<f32>>)> = std::thread::scope(|s| {
                let handles: Vec<_> = part
                    .chunks(part.len().div_ceil(workers))
                    .map(|chunk| {
                        s.spawn(move || {
                            let mut g: Vec<Vec<f32>> =
                                shared.p.iter().map(|p| vec![0.0; p.v.len()]).collect();
                            let l = chunk
                                .iter()
                                .map(|(x, y)| shared.backward(&shared.forward(x), *y, &mut g))
                                .sum();
                            (l, g)
                        })
                    })
                    .collect();
                handles.into_iter().map(|h| h.join().expect("worker")).collect()
            });
            for (i, p) in net.p.iter_mut().enumerate() {
                let mut g = vec![0f32; p.v.len()];
                for (_, part_g) in &results {
                    g.iter_mut().zip(&part_g[i]).for_each(|(a, b)| *a += b / part.len() as f32);
                }
                p.step(&g, lr, t);
            }
            loss += results.iter().map(|r| r.0).sum::<f32>();
        }
        println!(
            "epoch {epoch:2}: loss {:.4}, held-out accuracy {:.2} %",
            loss / train.len() as f32,
            evaluate(&net, &test).0 * 100.0
        );
    }
    let (accuracy, matrix) = evaluate(&net, &test);
    println!("rows are truth, columns are predictions, order {LABELS:?}");
    matrix.iter().for_each(|row| println!("{row:4?}"));
    assert!(accuracy > 0.95, "not good enough to ship");
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/models/silhouette.onnx");
    let bytes = net.onnx();
    std::fs::write(path, &bytes).expect("write model");
    println!("wrote {path} ({} KB) after {:.1?}", bytes.len() / 1024, started.elapsed());
}
