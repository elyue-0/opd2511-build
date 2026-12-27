// Test adapter for the actual host planner. No device context, driver or emitter.
use metal_plan::{CacheOwnershipTracker, CommandPlan, MemoryLimits, ResourceRegistry};
use native_metal_schema::*;

#[unsafe(no_mangle)]
pub extern "C" fn nm_v2_is_bc_format(fmt: u16) -> u32 {
    metal_plan::is_bc_format(fmt) as u32
}

#[unsafe(no_mangle)]
pub extern "C" fn nm_v2_block_height(fmt: u16) -> u32 {
    metal_plan::block_height(fmt)
}

#[unsafe(no_mangle)]
pub extern "C" fn check_plan(
    fmt: u16, bw: u32, bh: u32, bpb: u32, w: u32, h: u32, levels: u32, layers: u32,
    pitch_override: u32, pitch: u32, stride: u32, total: u64, src_offset: u64, dst_offset: u64,
    length: u64, expected_end: u32,
) {
    assert_eq!(metal_plan::format_block_info(fmt), (bw, bh, bpb));
    let layout = metal_plan::compute_linear_mip_layout_with_pitch0(
        w, h, fmt, levels, layers, pitch_override,
    ).unwrap();
    assert_eq!((layout.level_pitch[0], layout.layer_size_bytes, layout.total_bo_bytes),
               (pitch, stride, total));
    if levels > 1 {
        assert_eq!(layout.level_offset[1], expected_end);
        assert_eq!(layout.level_size[0], expected_end);
    }
    let mut resources = ResourceRegistry::new(13, MemoryLimits::default());
    let mut register = |id, va| {
        let desc = NmResourceDescriptor {
            token: NmResourceToken { id, generation: 1, kind: ResourceKind::Texture2D as u16, flags: 0 },
            gpu_addr: NmGpuAddress {
                va, address_space_generation: 13, size_bytes: total, align_bytes: 4096, flags: 0,
            },
            visibility: ResourceRegistry::default_visibility_for(CoherencyMode::OwnedCoherent, false),
            layout: ImageLayout::Linear as u16, pixel_format: fmt,
            width: w, height: h, stride_bytes: pitch,
        };
        resources.register_resource(desc, None, None).unwrap()
    };
    const SRC: u64 = 0x1_8000_0000;
    const DST: u64 = 0x1_c000_0000;
    assert!(total < DST - SRC);
    let src = register(1, SRC);
    let dst = register(2, DST);
    let mut plan = CommandPlan::new(23, BackendKind::XnuAdreno, 0, 0);
    plan.blit_copy_buffer(src, src_offset, dst, dst_offset, length);
    let batch = plan.freeze_to_batch(&resources, &mut CacheOwnershipTracker::default(), 1).unwrap();
    let bytes = &batch.batch_bytes;
    let hdr = validate_command_batch(bytes, 13).unwrap();
    assert_eq!((hdr.command_count, hdr.resource_count, hdr.reloc_count), (1, 2, 2));
    let at = hdr.commands_offset as usize;
    assert_eq!(u16::from_le_bytes(bytes[at..at+2].try_into().unwrap()),
               CommandOpcode::BlitCopyBuffer as u16);
    let arg = at + std::mem::offset_of!(NmCommandRecord, inline_args);
    for (chunk, value) in bytes[arg..arg+24].chunks_exact(8).zip([SRC+src_offset, DST+dst_offset, length]) {
        assert_eq!(u64::from_le_bytes(chunk.try_into().unwrap()), value);
    }
}
