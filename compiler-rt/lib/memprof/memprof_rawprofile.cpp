#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "memprof_rawprofile.h"
#include "profile/MemProfData.inc"
#include "sanitizer_common/sanitizer_allocator_internal.h"
#include "sanitizer_common/sanitizer_array_ref.h"
#include "sanitizer_common/sanitizer_common.h"
#include "sanitizer_common/sanitizer_stackdepot.h"
#include "sanitizer_common/sanitizer_stacktrace.h"
#include "sanitizer_common/sanitizer_vector.h"

namespace __memprof {
using ::__sanitizer::Vector;
using ::llvm::memprof::MemInfoBlock;
using SegmentEntry = ::llvm::memprof::SegmentEntry;
using Header = ::llvm::memprof::Header;
using ::llvm::memprof::encodeHistogramCount;

namespace {
template <class T> char *WriteBytes(const T &Pod, char *Buffer) {
  static_assert(is_trivially_copyable<T>::value, "T must be POD");
  const uint8_t *Src = reinterpret_cast<const uint8_t *>(&Pod);

  for (size_t I = 0; I < sizeof(T); ++I)
#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
    // Reverse byte order since reader is little-endian.
    Buffer[I] = Src[sizeof(T) - 1 - I];
#else
    Buffer[I] = Src[I];
#endif
  return Buffer + sizeof(T);
}

struct MIBSerializationEntry {
  uptr alloc_id;
  u64 stack_id;
};

using MIBSerializationEntries = Vector<MIBSerializationEntry>;

void RecordMIBEntry(const uptr AllocId, LockedMemInfoBlock *const &MIB,
                    void *Arg) {
  auto *Entries = reinterpret_cast<MIBSerializationEntries *>(Arg);

  SpinMutexLock Lock(&MIB->mutex);

  const u64 StackId = MIB->stack_id;
  const StackTrace St = StackDepotGet(StackId);

  // Printf(
  //     "[MEMPROF SERIALIZE] alloc_id=%zu stack_id=%llu "
  //     "addr=0x%zx trace=%p frames=%zu\n",
  //     AllocId,
  //     StackId,
  //     MIB->addr,
  //     St.trace,
  //     St.size);

  CHECK_NE(AllocId, 0U);
  CHECK_NE(StackId, 0U);
  CHECK(St.trace != nullptr);
  CHECK_GT(St.size, 0U);

  Entries->PushBack({AllocId, StackId});
}

u64 SegmentSizeBytes(ArrayRef<LoadedModule> Modules) {
  u64 NumSegmentsToRecord = 0;
  for (const auto &Module : Modules) {
    for (const auto &Segment : Module.ranges()) {
      if (Segment.executable)
        NumSegmentsToRecord++;
    }
  }

  return sizeof(u64) // A header which stores the number of records.
         + sizeof(SegmentEntry) * NumSegmentsToRecord;
}

// The segment section uses the following format:
// ---------- Segment Info
// Num Entries
// ---------- Segment Entry
// Start
// End
// Offset
// UuidSize
// Uuid 32B
// ----------
// ...
void SerializeSegmentsToBuffer(ArrayRef<LoadedModule> Modules,
                               const u64 ExpectedNumBytes, char *&Buffer) {
  char *Ptr = Buffer;
  // Reserve space for the final count.
  Ptr += sizeof(u64);

  u64 NumSegmentsRecorded = 0;

  for (const auto &Module : Modules) {
    for (const auto &Segment : Module.ranges()) {
      if (Segment.executable) {
        SegmentEntry Entry(Segment.beg, Segment.end, Module.base_address());
        CHECK(Module.uuid_size() <= MEMPROF_BUILDID_MAX_SIZE);
        Entry.BuildIdSize = Module.uuid_size();
        memcpy(Entry.BuildId, Module.uuid(), Module.uuid_size());
        memcpy(Ptr, &Entry, sizeof(SegmentEntry));
        Ptr += sizeof(SegmentEntry);
        NumSegmentsRecorded++;
      }
    }
  }
  // Store the number of segments we recorded in the space we reserved.
  *((u64 *)Buffer) = NumSegmentsRecorded;
  CHECK(ExpectedNumBytes >= static_cast<u64>(Ptr - Buffer) &&
        "Expected num bytes != actual bytes written");
}

u64 StackSizeBytes(const Vector<u64> &StackIds) {
  u64 NumBytesToWrite = sizeof(u64);

  const u64 NumIds = StackIds.Size();
  for (unsigned k = 0; k < NumIds; ++k) {
    const u64 Id = StackIds[k];
    // One entry for the id and then one more for the number of stack pcs.
    NumBytesToWrite += 2 * sizeof(u64);
    const StackTrace St = StackDepotGet(Id);

    CHECK(St.trace != nullptr && St.size > 0 && "Empty stack trace");
    for (uptr i = 0; i < St.size && St.trace[i] != 0; i++) {
      NumBytesToWrite += sizeof(u64);
    }
  }
  return NumBytesToWrite;
}

// The stack info section uses the following format:
//
// ---------- Stack Info
// Num Entries
// ---------- Stack Entry
// Num Stacks
// PC1
// PC2
// ...
// ----------
void SerializeStackToBuffer(const Vector<u64> &StackIds,
                            const u64 ExpectedNumBytes, char *&Buffer) {
  const u64 NumIds = StackIds.Size();
  char *Ptr = Buffer;
  Ptr = WriteBytes(static_cast<u64>(NumIds), Ptr);

  for (unsigned k = 0; k < NumIds; ++k) {
    const u64 Id = StackIds[k];
    Ptr = WriteBytes(Id, Ptr);
    Ptr += sizeof(u64); // Bump it by u64, we will fill this in later.
    u64 Count = 0;
    const StackTrace St = StackDepotGet(Id);
    for (uptr i = 0; i < St.size && St.trace[i] != 0; i++) {
      // PCs in stack traces are actually the return addresses, that is,
      // addresses of the next instructions after the call.
      uptr pc = StackTrace::GetPreviousInstructionPc(St.trace[i]);
      Ptr = WriteBytes(static_cast<u64>(pc), Ptr);
      ++Count;
    }
    // Store the count in the space we reserved earlier.
    *(u64 *)(Ptr - (Count + 1) * sizeof(u64)) = Count;
  }

  CHECK(ExpectedNumBytes >= static_cast<u64>(Ptr - Buffer) &&
        "Expected num bytes != actual bytes written");
}

// The MIB section has the following format:
// ---------- MIB Info
// Num Entries
// ---------- MIB Entry 0
// Alloc Count
// ...
//       ---- AccessHistogram Entry 0
//            ...
//       ---- AccessHistogram Entry AccessHistogramSize - 1
// ---------- MIB Entry 1
// Alloc Count
// ...
//       ---- AccessHistogram Entry 0
//            ...
//       ---- AccessHistogram Entry AccessHistogramSize - 1
// ----------
void SerializeMIBInfoToBuffer(MIBMapTy &MIBMap,
                              const MIBSerializationEntries &Entries,
                              const u64 ExpectedNumBytes, char *&Buffer) {
  char *Ptr = Buffer;

  const u64 NumEntries = Entries.Size();
  Ptr = WriteBytes(NumEntries, Ptr);

  for (u64 I = 0; I < NumEntries; ++I) {
    const uptr AllocId = Entries[I].alloc_id;
    const u64 StackId = Entries[I].stack_id;

    // The MIBMap is keyed by the unique allocation ID.
    MIBMapTy::Handle H(&MIBMap, AllocId,
                       /*remove=*/true,
                       /*create=*/false);

    CHECK(H.exists());

    LockedMemInfoBlock *LMIB = *H;
    CHECK(LMIB != nullptr);

    SpinMutexLock Lock(&LMIB->mutex);

    CHECK_EQ(static_cast<u64>(LMIB->stack_id), StackId);

    const StackTrace St = StackDepotGet(StackId);
    CHECK(St.trace != nullptr);
    CHECK_GT(St.size, 0U);

    /*
     * The standard raw profile expects this value to be the StackDepot
     * stack ID—not the allocation ID.
     */
    Ptr = WriteBytes(StackId, Ptr);

    auto &MIB = LMIB->mib;
    Ptr = WriteBytes(MIB, Ptr);

    for (u64 J = 0; J < MIB.AccessHistogramSize; ++J) {
      const u16 HistogramEntry =
          encodeHistogramCount(reinterpret_cast<u64 *>(MIB.AccessHistogram)[J]);

      Ptr = WriteBytes(HistogramEntry, Ptr);
    }

    if (MIB.AccessHistogramSize > 0) {
      InternalFree(reinterpret_cast<void *>(MIB.AccessHistogram));
    }

    /*
     * The upstream implementation removes the map entry but does not
     * appear to free the LockedMemInfoBlock here. Preserve upstream
     * behavior initially while debugging.
     */
  }

  CHECK(ExpectedNumBytes >= static_cast<u64>(Ptr - Buffer) &&
        "Expected num bytes smaller than bytes written");
}
} // namespace

bool ContainsStackId(const Vector<u64> &StackIds, u64 StackId) {
  for (uptr I = 0; I < StackIds.Size(); ++I) {
    if (StackIds[I] == StackId)
      return true;
  }

  return false;
}

void BuildUniqueStackIds(const MIBSerializationEntries &Entries,
                         Vector<u64> &StackIds) {
  for (uptr I = 0; I < Entries.Size(); ++I) {
    const u64 StackId = Entries[I].stack_id;

    if (!ContainsStackId(StackIds, StackId))
      StackIds.PushBack(StackId);
  }
}

// Format
// ---------- Header
// Magic
// Version
// Total Size
// Segment Offset
// MIB Info Offset
// Stack Offset
// ---------- Segment Info
// Num Entries
// ---------- Segment Entry
// Start
// End
// Offset
// BuildID 32B
// ----------
// ...
// ----------
// Optional Padding Bytes
// ---------- MIB Info
// Num Entries
// ---------- MIB Entry
// Alloc Count
// ...
//       ---- AccessHistogram Entry 0
//            ...
//       ---- AccessHistogram Entry AccessHistogramSize - 1
// ---------- MIB Entry 1
// Alloc Count
// ...
//       ---- AccessHistogram Entry 0
//            ...
//       ---- AccessHistogram Entry AccessHistogramSize - 1
// Optional Padding Bytes
// ---------- Stack Info
// Num Entries
// ---------- Stack Entry
// Num Stacks
// PC1
// PC2
// ...
// ----------
// Optional Padding Bytes
u64 SerializeToRawProfile(MIBMapTy &MIBMap, ArrayRef<LoadedModule> Modules,
                          char *&Buffer) {
  const u64 NumSegmentBytes = RoundUpTo(SegmentSizeBytes(Modules), 8);

  /*
   * One entry for every individual allocation.
   */
  MIBSerializationEntries Entries;

  MIBMap.ForEach(RecordMIBEntry, reinterpret_cast<void *>(&Entries));

  /*
   * One stack record for every unique StackDepot ID.
   */
  Vector<u64> StackIds;
  BuildUniqueStackIds(Entries, StackIds);

  const u64 NumMIBInfoBytes = RoundUpTo(
      sizeof(u64) + Entries.Size() * (sizeof(u64) + sizeof(MemInfoBlock)), 8);

  u64 TotalAccessHistogramEntries = 0;

  MIBMap.ForEach(
      [](const uptr Key, UNUSED LockedMemInfoBlock *const &MIB, void *Arg) {
        auto *Count = reinterpret_cast<u64 *>(Arg);

        *Count += MIB->mib.AccessHistogramSize;
      },
      reinterpret_cast<void *>(&TotalAccessHistogramEntries));

  const u64 NumHistogramBytes =
      RoundUpTo(TotalAccessHistogramEntries * sizeof(uint16_t), 8);

  const u64 NumStackBytes = RoundUpTo(StackSizeBytes(StackIds), 8);

  const u64 TotalSizeBytes =
      RoundUpTo(sizeof(Header) + NumSegmentBytes + NumStackBytes +
                    NumMIBInfoBytes + NumHistogramBytes,
                8);

  Buffer = reinterpret_cast<char *>(InternalAlloc(TotalSizeBytes));

  char *Ptr = Buffer;

  Header HeaderValue{MEMPROF_RAW_MAGIC_64,
                     MEMPROF_RAW_VERSION,
                     static_cast<u64>(TotalSizeBytes),
                     sizeof(Header),
                     sizeof(Header) + NumSegmentBytes,
                     sizeof(Header) + NumSegmentBytes + NumMIBInfoBytes +
                         NumHistogramBytes};

  Ptr = WriteBytes(HeaderValue, Ptr);

  SerializeSegmentsToBuffer(Modules, NumSegmentBytes, Ptr);

  Ptr += NumSegmentBytes;

  SerializeMIBInfoToBuffer(MIBMap, Entries, NumMIBInfoBytes + NumHistogramBytes,
                           Ptr);

  Ptr += NumMIBInfoBytes + NumHistogramBytes;

  SerializeStackToBuffer(StackIds, NumStackBytes, Ptr);

  return TotalSizeBytes;
}
} // namespace __memprof
