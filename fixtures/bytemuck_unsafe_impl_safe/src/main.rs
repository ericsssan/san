//! Negative fixture: san must emit ZERO findings.
//! bytemuck traits obtained through the derive macros (which check layout at
//! compile time) and the safe casting functions; no hand-written `unsafe impl`.
#[derive(Copy, Clone, Default)]
#[repr(C)]
struct MyVertex {
    x: f32,
    y: f32,
    z: f32,
}

fn main() {
    // Primitive arrays are Pod already.
    let floats = [1.0f32, 2.0, 3.0];
    let bytes: &[u8] = bytemuck::cast_slice(&floats);
    let back: &[f32] = bytemuck::cast_slice(bytes);
    let n: u32 = bytemuck::cast(1.5f32);
    let checked = bytemuck::try_cast_slice::<u8, u32>(&[0u8; 3]);
    let v = MyVertex::default();
    println!("{} {:?} {} {} {}", bytes.len(), back, n, checked.is_err(), v.x + v.y + v.z);
}
