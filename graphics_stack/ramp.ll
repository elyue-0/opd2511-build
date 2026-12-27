; Independent LLVM input with AIR metadata. The vertex-ID triangle covers the
; clip plane and passes two texture coordinates to a small gradient function.
source_filename = "opd2511-offline-ramp"
target triple = "air64-apple-macosx14.0.0"

define { <4 x float>, <2 x float> } @opd_vertex(i32 %id) {
entry:
  %twice = shl i32 %id, 1
  %ux = and i32 %twice, 2
  %uy = and i32 %id, 2
  %u = uitofp i32 %ux to float
  %v = uitofp i32 %uy to float
  %x2 = fmul float %u, 2.0
  %y2 = fmul float %v, 2.0
  %x = fsub float %x2, 1.0
  %y = fsub float %y2, 1.0
  %p0 = insertelement <4 x float> <float 0.0, float 0.0, float 0.0, float 1.0>, float %x, i32 0
  %p1 = insertelement <4 x float> %p0, float %y, i32 1
  %t0 = insertelement <2 x float> zeroinitializer, float %u, i32 0
  %t1 = insertelement <2 x float> %t0, float %v, i32 1
  %r0 = insertvalue { <4 x float>, <2 x float> } zeroinitializer, <4 x float> %p1, 0
  %r1 = insertvalue { <4 x float>, <2 x float> } %r0, <2 x float> %t1, 1
  ret { <4 x float>, <2 x float> } %r1
}

define <4 x float> @opd_fragment(<2 x float> %uv) {
entry:
  %u = extractelement <2 x float> %uv, i32 0
  %v = extractelement <2 x float> %uv, i32 1
  %product = fmul float %u, %v
  %scaled = fmul float %product, 0.5
  %blue = fadd float %scaled, 0.125
  %r = insertelement <4 x float> <float 0.0, float 0.0, float 0.0, float 1.0>, float %u, i32 0
  %g = insertelement <4 x float> %r, float %v, i32 1
  %b = insertelement <4 x float> %g, float %blue, i32 2
  ret <4 x float> %b
}

!air.version = !{!0}
!air.language_version = !{!1}
!air.vertex = !{!2}
!air.fragment = !{!8}
!0 = !{i32 2, i32 6, i32 0}
!1 = !{!"Metal", i32 3, i32 1, i32 0}
!2 = !{ptr @opd_vertex, !3, !4}
!3 = !{!5, !6}
!4 = !{!7}
!5 = !{!"air.position", !"air.arg_type_name", !"float4", !"air.arg_name", !"position"}
!6 = !{!"air.vertex_output", !"user(locn0)", !"air.arg_type_name", !"float2", !"air.arg_name", !"uv"}
!7 = !{i32 0, !"air.vertex_id", !"air.arg_type_name", !"uint", !"air.arg_name", !"id"}
!8 = !{ptr @opd_fragment, !9, !10}
!9 = !{!11}
!10 = !{!12}
!11 = !{!"air.render_target", i32 0, i32 0, !"air.arg_type_name", !"float4", !"air.arg_name", !"color"}
!12 = !{i32 0, !"air.fragment_input", !"user(locn0)", !"air.center", !"air.perspective", !"air.arg_type_name", !"float2", !"air.arg_name", !"uv"}
