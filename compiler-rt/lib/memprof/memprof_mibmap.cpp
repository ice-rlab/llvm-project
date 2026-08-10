//===-- memprof_mibmap.cpp -----------------------------------------------===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//
//
// This file is a part of MemProfiler, a memory profiler.
//
//===----------------------------------------------------------------------===//

#include "memprof_mibmap.h"
#include "profile/MemProfData.inc"
#include "sanitizer_common/sanitizer_allocator_internal.h"
#include "sanitizer_common/sanitizer_mutex.h"

namespace __memprof {
using ::llvm::memprof::MemInfoBlock;

void InsertOrMerge(const uptr Id, const u64 StackId, const MemInfoBlock &Block,
                   MIBMapTy &Map) {
  CHECK_NE(Id, 0U);
  CHECK_NE(StackId, 0U);

  MIBMapTy::Handle H(&Map, Id,
                     /*remove=*/false,
                     /*create=*/true);

  CHECK(H.created());

  LockedMemInfoBlock *LMIB = reinterpret_cast<LockedMemInfoBlock *>(
      InternalAlloc(sizeof(LockedMemInfoBlock)));

  CHECK(LMIB != nullptr);

  LMIB->mutex.Init();
  LMIB->stack_id = StackId;
  LMIB->mib = Block;

  *H = LMIB;
}

} // namespace __memprof
