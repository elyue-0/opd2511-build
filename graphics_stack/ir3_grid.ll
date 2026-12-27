; Independent, host-only two-dimensional LLVM input with AIR metadata.
; The row pitch stays 3392 pixels in the smaller viewport control.
source_filename = "opd2511-grid-fixture"
target triple = "air64-apple-macosx14.0.0"

define void @opd_grid(ptr addrspace(1) %out, <2 x i32> %gid) {
entry:
  %x = extractelement <2 x i32> %gid, i32 0
  %y = extractelement <2 x i32> %gid, i32 1
  %validx = icmp ult i32 %x, 3392
  %validy = icmp ult i32 %y, 2400
  %valid = and i1 %validx, %validy
  br i1 %valid, label %store, label %done
store:
  %row = mul i32 %y, 3392
  %index = add i32 %row, %x
  %dst = getelementptr i32, ptr addrspace(1) %out, i32 %index
  store i32 -13347208, ptr addrspace(1) %dst, align 4
  br label %done
done:
  ret void
}

!air.version = !{!0}
!air.language_version = !{!1}
!air.kernel = !{!2}
!0 = !{i32 2, i32 6, i32 0}
!1 = !{!"Metal", i32 3, i32 1, i32 0}
!2 = !{ptr @opd_grid, !3, !4, !7}
!3 = !{}
!4 = !{!5, !6}
!5 = !{i32 0, !"air.buffer", !"air.location_index", i32 0, i32 1, !"air.write", !"air.address_space", i32 1, !"air.arg_type_size", i32 4, !"air.arg_type_align_size", i32 4, !"air.arg_type_name", !"uint", !"air.arg_name", !"out"}
!6 = !{i32 1, !"air.thread_position_in_grid", !"air.arg_type_name", !"uint2", !"air.arg_name", !"gid"}
!7 = !{!"air.reqd_workgroup_size", i32 16, i32 16, i32 1}
