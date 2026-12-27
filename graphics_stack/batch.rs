// No device connections. Emit a CRC-bearing XNU CommandBatch into host memory.
use metal_plan::{
    CacheOwnershipTracker, CommandPlan, MemoryLimits, ResourceRegistry, validate_gop_scanout_target,
};
use native_metal_schema::*;
use std::io::{self, Write};

fn main() {
    let mut visible = ResourceRegistry::default_visibility_for(CoherencyMode::OwnedCoherent, false);
    visible.capability_flags |= visibility_flags::SCANOUT_COMPATIBLE;
    let texture = NmResourceDescriptor {
        token: NmResourceToken { id: 10, generation: 1, kind: ResourceKind::Texture2D as u16, flags: 0 },
        gpu_addr: NmGpuAddress {
            va: 0x1_8010_0000, address_space_generation: 13, size_bytes: 32563200,
            align_bytes: 4096, flags: 0,
        },
        visibility: visible,
        layout: ImageLayout::Linear as u16,
        pixel_format: PixelFormat::Bgra8Unorm as u16,
        width: 3392, height: 2400, stride_bytes: 13568,
    };
    const QUALIFIED: u32 = 0x4405_0a31; // Synthetic 3-slice example only.
    if cfg!(upstream_control) {
        assert!(is_supported_adreno_chip(ADRENO840_CHIP_ID));
        assert_eq!(validate_gop_scanout_target(&texture),
                   Err("scanout dimensions must match 3048x2032 or 3000x2120"));
        return;
    }
    assert!(is_supported_adreno_chip(QUALIFIED));
    let mut key = metal_plan::PipelineCacheKeyInput {
        chip_id: QUALIFIED,
        compiler_rev: include_str!("checked-rev").into(),
        shader_abi: 1, shader_content_hash: [1; 32], function_constants_hash: [0; 32],
        attachment_formats: vec![texture.pixel_format], sample_count: 1,
        linked_function_hashes: vec![], missing_linked_functions: vec![],
        resource_layout_hash: [0; 32], specialization_hash: [0; 32], driver_feature_bits: 0,
    };
    let checked_digest = key.compute_digest().unwrap();
    key.compiler_rev = include_str!("original-rev").into();
    assert_ne!(checked_digest, key.compute_digest().unwrap());
    for id in [0, ADRENO740_CHIP_ID, ADRENO750_CHIP_ID, ADRENO840_CHIP_ID,
               0x4405_0a11, 0x4405_0a21, 0x4405_0a32, 0x4405_0aff] {
        key.chip_id = id;
        assert_eq!(key.compute_digest(), Err(metal_plan::PipelineKeyError::WrongChipId(id)));
    }
    key.chip_id = QUALIFIED;
    key.missing_linked_functions.push("missing".into());
    assert!(matches!(key.compute_digest(), Err(metal_plan::PipelineKeyError::MissingLinkedFunction(_))));
    validate_gop_scanout_target(&texture).unwrap();
    let reject = |mutate: fn(&mut NmResourceDescriptor)| {
        let mut copy = texture;
        mutate(&mut copy);
        assert!(validate_gop_scanout_target(&copy).is_err());
    };
    reject(|d| d.visibility.capability_flags = 0);
    reject(|d| d.visibility.capability_flags |= visibility_flags::EXTERNAL_SHARED);
    reject(|d| d.visibility.gpu_access_mask = 1);
    reject(|d| d.visibility.coherency_mode = 99);
    reject(|d| d.visibility.coherency_mode = CoherencyMode::HostImportExplicitMaint as u32);
    reject(|d| d.token.id = 0);
    reject(|d| d.token.generation = 0);
    reject(|d| d.visibility.coherency_mode = CoherencyMode::Invalid as u32);
    reject(|d| d.layout = ImageLayout::Ubwc4 as u16);
    reject(|d| d.token.kind = ResourceKind::Buffer as u16);
    reject(|d| d.pixel_format = PixelFormat::Rgba16Float as u16);
    reject(|d| d.stride_bytes -= 64);
    reject(|d| d.stride_bytes += 64);
    reject(|d| d.gpu_addr.size_bytes -= 1);
    reject(|d| d.gpu_addr.va = u64::MAX - 4095);
    reject(|d| d.gpu_addr.va += 64);
    reject(|d| d.gpu_addr.va = 0);
    reject(|d| d.gpu_addr.address_space_generation = 0);
    reject(|d| std::mem::swap(&mut d.width, &mut d.height));

    let mut resources = ResourceRegistry::new(13, MemoryLimits::default());
    let target = resources.register_resource(texture, None, None).unwrap();
    let mut plan = CommandPlan::new(23, BackendKind::XnuAdreno, 0, 0);
    plan.set_chip_id(QUALIFIED);
    plan.blit_clear_texture(target, [0x34, 0x56, 0x78, 0xff]);
    plan.present_scanout(target);
    let batch = plan.freeze_to_batch(&resources, &mut CacheOwnershipTracker::default(), 1).unwrap();
    io::stdout().lock().write_all(&batch.batch_bytes).unwrap();
}
