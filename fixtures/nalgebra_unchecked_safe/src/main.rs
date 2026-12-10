//! Negative fixture: san must emit ZERO findings.
//! nalgebra through checked APIs: `try_inverse`, slice constructors that check
//! length, and rotation updates that keep the matrix orthonormal.
use nalgebra::{Matrix3, MatrixView3, Rotation3, Scale3, Vector3};

fn main() {
    let rot = Rotation3::from_axis_angle(&Vector3::z_axis(), 0.5);
    let composed = rot * Rotation3::identity();
    let scale = Scale3::new(2.0f32, 3.0, 4.0);
    let inv = scale.try_inverse();
    let data = vec![1.0f32; 9];
    let view = MatrixView3::from_slice(&data);
    let m = Matrix3::<f32>::identity().try_inverse();
    println!("{} {:?} {} {:?}", composed.angle(), inv.is_some(), view.sum(), m.is_some());
}
