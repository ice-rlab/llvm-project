#ifndef MEMPROF_MIBMAP_H_
#define MEMPROF_MIBMAP_H_

#include <stdint.h>

#include "profile/MemProfData.inc"
#include "sanitizer_common/sanitizer_addrhashmap.h"
#include "sanitizer_common/sanitizer_mutex.h"

namespace __memprof {

struct LockedMemInfoBlock {
  __sanitizer::StaticSpinMutex mutex;
  // Call stack id for this allocation, used to print the stack trace.
  u32 stack_id;
  // Starting address returned by the allocator. Primary key for joining with
  // simulator access traces.
  uptr addr;
  ::llvm::memprof::MemInfoBlock mib;
};

// The MIB map stores a mapping from monotonic alloc IDs to MemInfoBlocks.
// Each entry represents one individual allocation (no merging).
typedef __sanitizer::AddrHashMap<LockedMemInfoBlock *, 200003> MIBMapTy;

// Insert a new MemInfoBlock keyed by a unique AllocId.
// StackId is the call stack id; Addr is the starting address returned to the
// user.
void InsertOrMerge(const uptr AllocId,
                   const ::llvm::memprof::MemInfoBlock &Block, MIBMapTy &Map,
                   u32 StackId, uptr Addr);

} // namespace __memprof

#endif // MEMPROF_MIBMAP_H_
