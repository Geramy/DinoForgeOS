//===-- DinoForgeSchedHints.h - Cooperative Preemption LLVM Pass -*- C++ -*-===//
//
// DinoForgeOS Cooperative Preemption & Scheduling Hints Pass (`DFSC` v1):
//   - Identifies lock/unlock critical sections (`pthread_mutex_*`, `std::mutex`,
//     Rust `std::sync::Mutex`, `musl` `__lock`/`__unlock`, or annotated helpers)
//     and emits relocatable `[start_pc, end_pc)` ranges into `.dinoforge.sched.crit`.
//   - Inserts branchless `PreemptControlPage::preempt_requested` poll + out-of-line
//     cold `SyscallNr::YieldSafePoint` (`127`) thunk at outer loop back-edges and
//     post-unlock safe-points (`cbnz` on AArch64, `test+jnz` on x86_64).
//   - Leaves tight inner SIMD / vector / compute loops completely uninstrumented
//     so single-threaded uncontended loop overhead remains < 1%.
//
//===----------------------------------------------------------------------===//

#ifndef LLVM_TRANSFORMS_INSTRUMENTATION_DINOFORGESCHEDHINTS_H
#define LLVM_TRANSFORMS_INSTRUMENTATION_DINOFORGESCHEDHINTS_H

#include "llvm/IR/PassManager.h"

namespace llvm {

struct DinoForgeSchedHintsOptions {
  bool EmitYieldSyscall = false;
  bool AutoDetectTargetSyscall = true;
  uint32_t WorkloadClass = 0; // SchedWorkloadClass::Unspecified
  uint32_t GraceHintNs = 25000;
};

class DinoForgeSchedHintsPass : public PassInfoMixin<DinoForgeSchedHintsPass> {
public:
  explicit DinoForgeSchedHintsPass(DinoForgeSchedHintsOptions Opts = {})
      : Opts(Opts) {}

  PreservedAnalyses run(Module &M, ModuleAnalysisManager &MAM);

  static bool isRequired() { return true; }

private:
  DinoForgeSchedHintsOptions Opts;
};

} // namespace llvm

#endif // LLVM_TRANSFORMS_INSTRUMENTATION_DINOFORGESCHEDHINTS_H
