// Explicit OPD2511 planner build. Synthetic BOs only in the host test.
// The X byte of BGRX is unspecified. The planner's BGRA format describes
// memory channel order, and does not select a DPU mode or confer ownership.
pub fn validate_gop_scanout_target(desc: &NmResourceDescriptor) -> Result<(), &'static str> {
    use native_metal_schema::{CoherencyMode, ResourceKind};
    if desc.token.kind != ResourceKind::Texture2D as u16
        || desc.token.id == 0 || desc.token.generation == 0
        || desc.visibility.capability_flags != visibility_flags::SCANOUT_COMPATIBLE
        || desc.visibility.gpu_access_mask != 3
        || desc.visibility.coherency_mode != CoherencyMode::OwnedCoherent as u32
    {
        return Err("OPD2511 needs an approved readable and writable texture");
    }
    if (desc.width, desc.height, desc.stride_bytes) != (3392, 2400, 13568)
        || desc.pixel_format != PixelFormat::Bgra8Unorm as u16
        || desc.layout != ImageLayout::Linear as u16
    {
        return Err("OPD2511 needs the observed linear BGRX geometry");
    }
    let a = desc.gpu_addr;
    let required = u64::from(desc.stride_bytes) * u64::from(desc.height);
    if a.va == 0 || a.align_bytes < 4096 || !a.align_bytes.is_power_of_two()
        || a.va % u64::from(a.align_bytes) != 0 || a.size_bytes < required
        || a.va.checked_add(a.size_bytes).is_none() || a.address_space_generation == 0
    {
        return Err("OPD2511 texture backing is invalid");
    }
    Ok(())
}
