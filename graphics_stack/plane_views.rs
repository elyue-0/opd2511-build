// No resource allocation. Use the original planner's combined and per-plane math.
use metal_plan::{compute_tiled63_layout, compute_ubwc4_layout, validate_tiled63_surface,
                 MemoryLimits, ResourceError, ResourceRegistry};
use native_metal_schema::*;

fn main() {
    if std::env::args().nth(1).as_deref() == Some("registry") {
        return registry();
    }
    const D: u16 = PixelFormat::Depth32Float as u16;
    const S: u16 = PixelFormat::Stencil8 as u16;
    const DS: u16 = PixelFormat::Depth32FloatStencil8 as u16;
    let visibility = ResourceRegistry::default_visibility_for(CoherencyMode::OwnedCoherent, false);
    for (w, h) in [(64, 64), (257, 129), (3392, 2400)] {
        for samples in [1, 2, 4] {
            let depth = compute_tiled63_layout(w, h, D, samples, 1).unwrap();
            let stencil = compute_tiled63_layout(w, h, S, samples, 1).unwrap();
            let combined = compute_tiled63_layout(w, h, DS, samples, 4).unwrap();
            assert_eq!(combined.layer_size, depth.layer_size + stencil.layer_size);
            assert_eq!(combined.total_bo_bytes, 4 * u64::from(combined.layer_size));
            assert!(compute_ubwc4_layout(w, h, DS, samples, 1, 1).is_none());
            for extra in [0, depth.pitch_align_bytes] {
                let pitch = depth.pixel_pitch + extra;
                let depth_size = (u64::from(pitch) * u64::from(depth.pixel_height_aligned)).next_multiple_of(4096);
                let step = depth_size + u64::from(stencil.layer_size);
                let mut d = NmResourceDescriptor {
                    token: NmResourceToken { id: 1, generation: 1, kind: ResourceKind::Texture2D as u16, flags: 0 },
                    gpu_addr: NmGpuAddress {
                        va: 0x1_8010_0000, address_space_generation: 13, size_bytes: step,
                        align_bytes: 4096, flags: 0,
                    },
                    visibility, layout: ImageLayout::Tiled6_3 as u16, pixel_format: DS,
                    width: w, height: h, stride_bytes: pitch,
                };
                let one = validate_tiled63_surface(&d, samples).unwrap();
                assert_eq!(one.total_bo_bytes, step);
                d.gpu_addr.size_bytes -= 1;
                assert!(validate_tiled63_surface(&d, samples).is_none());
                println!("{w} {h} {samples} {pitch} {depth_size} {} {} {step}",
                         stencil.pixel_pitch, stencil.layer_size);
            }
        }
    }
}

// Feed the C++ view and nested-view spans into the actual Rust registry.
// Validation of the full interleaved extent is separate from the planner's
// per-plane check, which deliberately examines one layer.
fn registry() {
    let records = std::fs::read_to_string("observed.txt").unwrap();
    let mut accepted = 0;
    let mut over_limit = 0;
    let cap = MemoryLimits::default().max_resident_bytes;
    for row in records.lines() {
        let v: Vec<u64> = row.split_whitespace().take(17).map(|n| n.parse().unwrap()).collect();
        let samples = v[2] as u32;
        let mut desc = NmResourceDescriptor {
            token: NmResourceToken { id: 1, generation: 1, kind: ResourceKind::Texture2D as u16, flags: 0 },
            gpu_addr: NmGpuAddress {
                va: 0x1_8010_0000, address_space_generation: 13, size_bytes: 4 * v[4],
                align_bytes: 4096, flags: 0,
            },
            visibility: ResourceRegistry::default_visibility_for(CoherencyMode::OwnedCoherent, false),
            layout: ImageLayout::Tiled6_3 as u16,
            pixel_format: PixelFormat::Depth32FloatStencil8 as u16,
            width: v[0] as u32, height: v[1] as u32, stride_bytes: v[14] as u32,
        };
        let root_size = desc.gpu_addr.size_bytes;
        assert_eq!(validate_tiled63_surface(&desc, samples).unwrap().total_bo_bytes, v[4]);
        let mut registry = ResourceRegistry::new(13, MemoryLimits::default());
        let result = registry.register_resource(desc, None, None);
        if root_size > cap {
            assert!(matches!(result, Err(ResourceError::QuotaExceeded("max_resident_bytes"))));
            assert_eq!(registry.accounting().resident_bytes, 0);
            over_limit += 1;
            continue;
        }
        let root = result.unwrap();
        let mut parent = root;
        desc.token.kind = ResourceKind::TextureView as u16;
        desc.pixel_format = v[3] as u16;
        desc.stride_bytes = v[7] as u32;
        for (offset, size) in [(v[12], v[13]), (v[15], v[16])] {
            assert!(offset + size <= desc.gpu_addr.size_bytes);
            desc.gpu_addr.va += offset;
            desc.gpu_addr.size_bytes = size;
            desc.token.id += 1;
            assert_eq!(validate_tiled63_surface(&desc, samples).unwrap().total_bo_bytes, v[16]);
            let view = registry.register_resource(desc, Some(parent), None).unwrap();
            assert!(registry.resources_alias(view, root) && registry.resources_alias(view, parent));
            parent = view;
        }
        let acc = registry.accounting();
        assert_eq!((acc.active_resource_count, acc.resident_bytes), (3, root_size));
        accepted += 1;
    }
    assert_eq!((accepted, over_limit), (160, 20));
    println!("{accepted} {over_limit} {cap}");
}
