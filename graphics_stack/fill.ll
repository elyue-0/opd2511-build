; Host parser fixture only. One uint per invocation in a linear output buffer.
source_filename = "opd2511-parser-fixture"
target triple = "air64-apple-macosx14.0.0"

define void @opd_fill(ptr addrspace(1) %out, i32 %tid) {
entry:
  %valid = icmp ult i32 %tid, 8140800
  br i1 %valid, label %store, label %done
store:
  %dst = getelementptr i32, ptr addrspace(1) %out, i32 %tid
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
!2 = !{ptr @opd_fill, !3, !4, !7}
!3 = !{}
!4 = !{!5, !6}
!5 = !{i32 0, !"air.buffer", !"air.location_index", i32 0, i32 1, !"air.write", !"air.address_space", i32 1, !"air.arg_type_size", i32 4, !"air.arg_type_align_size", i32 4, !"air.arg_type_name", !"uint", !"air.arg_name", !"out"}
!6 = !{i32 1, !"air.thread_position_in_grid", !"air.arg_type_name", !"uint", !"air.arg_name", !"tid"}
!7 = !{!"air.reqd_workgroup_size", i32 64, i32 1, i32 1}
