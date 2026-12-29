//===-- DinoForgeSchedHints.cpp - Cooperative Preemption LLVM Pass --------===//
//
// Implements `-fdinoforge-sched-hints` / `DinoForgeSchedHintsPass`:
//   1. Detects lock/unlock critical sections (`pthread_mutex_*`, `std::mutex`,
//      Rust `std::sync::Mutex`, `musl` `__lock`/`__unlock`, etc.), maintains
//      `PreemptControlPage::in_critical_section` (offset 64), emits exact
//      relocatable `[start_pc, end_pc)` ranges into `.dinoforge.sched.crit`,
//      and inserts a post-unlock poll + safe point strictly outside `[start, end)`.
//   2. Inserts a single branchless `PREEMPT_REQUESTED` (offset 0) poll +
//      out-of-line cold `SyscallNr::YieldSafePoint` (`127`) thunk at outer loop
//      back-edges (`cbnz` on AArch64, `test+jnz` on x86_64) while leaving tight
//      inner SIMD / vector / compute loops 100% uninstrumented.
//
// Compatible with both LLVM 21 (Clang/LLD port) and LLVM 23 (rustc plugins).
//===----------------------------------------------------------------------===//

#ifdef DF_BUILD_PASS_PLUGIN
#include "DinoForgeSchedHints.h"
#else
#include "llvm/Transforms/Instrumentation/DinoForgeSchedHints.h"
#endif

#include "llvm/ADT/DenseSet.h"
#include "llvm/ADT/SmallPtrSet.h"
#include "llvm/ADT/SmallVector.h"
#include "llvm/Analysis/LoopInfo.h"
#include "llvm/IR/Attributes.h"
#include "llvm/IR/BasicBlock.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/Dominators.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/GlobalVariable.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/InlineAsm.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/IntrinsicInst.h"
#include "llvm/IR/Intrinsics.h"
#include "llvm/IR/MDBuilder.h"
#include "llvm/IR/Module.h"
#include "llvm/Passes/PassBuilder.h"
#if __has_include("llvm/Plugins/PassPlugin.h")
#include "llvm/Plugins/PassPlugin.h"
#else
#include "llvm/Passes/PassPlugin.h"
#endif
#include "llvm/Support/CommandLine.h"
#include "llvm/Support/raw_ostream.h"
#include "llvm/TargetParser/Triple.h"
#include "llvm/Transforms/Utils/BasicBlockUtils.h"

#include <atomic>
#include <cstdint>
#include <cstdlib>
#include <string>

using namespace llvm;

namespace {

// ABI constants mirrored from dinoforge/runtime/abi/src/sched.rs
constexpr uint32_t DF_SCHED_FLAG_COOP_YIELD = 1u << 0;
constexpr uint32_t DF_SCHED_FLAG_CRITICAL_SECTIONS = 1u << 1;
constexpr uint32_t DF_SCHED_FLAG_HAS_SAFE_POINTS = 1u << 3;

constexpr uint32_t DF_SCHED_CRIT_SPINLOCK = 1u << 0;
constexpr uint32_t DF_SCHED_CRIT_ALLOCATOR = 1u << 1;
[[maybe_unused]] constexpr uint32_t DF_SCHED_CRIT_ATOMIC_SEQ = 1u << 3;

constexpr uint32_t DF_SCHED_SP_LOOP_BACKEDGE = 1u << 0;
constexpr uint32_t DF_SCHED_SP_CALL_RETURN = 1u << 1;
constexpr uint32_t DF_SCHED_SP_EPOCH_BOUNDARY = 1u << 2;

constexpr uint64_t DF_YIELD_EXIT_CRITICAL = 1ull << 0;
constexpr uint64_t DF_YIELD_ACK_PREEMPT = 1ull << 1;

constexpr uint32_t DF_PREEMPT_PAGE_SIZE = 128;
constexpr uint32_t DF_PREEMPT_VERSION = 1;
constexpr uint64_t DF_OFFSET_IN_CRIT = 64;
constexpr uint64_t DF_OFFSET_YIELD_SEQ = 80;

constexpr uint32_t DF_WORKLOAD_UNSPECIFIED = 0;
constexpr uint32_t DF_WORKLOAD_LATENCY_CRITICAL = 2;
constexpr uint32_t DF_WORKLOAD_THROUGHPUT_COMPUTE = 3;

#ifdef DF_BUILD_PASS_PLUGIN
static cl::opt<bool> ClEnableSchedHints(
    "dinoforge-sched-hints",
    cl::desc("Enable DinoForgeOS cooperative preemption hints & .dinoforge.sched"),
    cl::init(true));
#else
static cl::opt<bool> ClEnableSchedHints(
    "dinoforge-sched-hints",
    cl::desc("Enable DinoForgeOS cooperative preemption hints & .dinoforge.sched"),
    cl::init(false));
#endif

static cl::opt<bool> ClEmitSyscall(
    "dinoforge-sched-syscall",
    cl::desc("Emit SyscallNr::YieldSafePoint (127) in cold preemption thunk"),
    cl::init(false));

static cl::opt<unsigned> ClWorkloadClass(
    "dinoforge-sched-workload-class",
    cl::desc("Override .dinoforge.sched workload class (0..5)"),
    cl::init(0));

static cl::opt<unsigned> ClGraceHintNs(
    "dinoforge-sched-grace-ns",
    cl::desc("Override .dinoforge.sched grace_hint_ns"),
    cl::init(25000));

static std::atomic<uint64_t> GLabelCounter{100000};

uint64_t nextLabelId() {
  // Reserve pairs [id, id+1] in 100000..999999 to avoid colliding with user asm.
  uint64_t v = GLabelCounter.fetch_add(2, std::memory_order_relaxed);
  return 100000u + (v % 800000u);
}

bool isDinoForgeTriple(const Triple &TT) {
  std::string S = TT.str();
  return TT.getOSName().starts_with_insensitive("dinoforge") ||
         S.find("dinoforge") != std::string::npos;
}

enum class CritKind {
  None,
  Mutex,
  Spinlock,
  Allocator,
};

CritKind classifyLockCallee(StringRef Name) {
  if (Name.empty())
    return CritKind::None;
  if (Name.contains("unlock") || Name.contains("try_lock") ||
      Name.contains("trylock") || Name.contains("contended"))
    return CritKind::None;
  if (Name == "pthread_mutex_lock" || Name == "pthread_rwlock_rdlock" ||
      Name == "pthread_rwlock_wrlock" || Name == "mtx_lock" ||
      Name == "__lock" || Name == "dinoforge_sched_crit_begin")
    return CritKind::Mutex;
  if (Name == "pthread_spin_lock")
    return CritKind::Spinlock;
  // libc++ std::mutex / std::shared_mutex / std::recursive_mutex
  if ((Name.contains("mutex") || Name.contains("Mutex")) &&
      (Name.contains("4lockEv") || Name.contains("11lock_sharedEv") ||
       Name.ends_with("lock") || Name.contains("::lock") ||
       Name.contains("4lock")))
    return CritKind::Mutex;
  // Rust std::sync::Mutex / parking_lot::RawMutex
  if ((Name.contains("Mutex") || Name.contains("RwLock") ||
       Name.contains("raw_mutex")) &&
      Name.contains("lock"))
    return CritKind::Mutex;
  return CritKind::None;
}

bool isUnlockCallee(StringRef Name) {
  if (Name.empty())
    return false;
  if (Name == "pthread_mutex_unlock" || Name == "pthread_rwlock_unlock" ||
      Name == "pthread_spin_unlock" || Name == "mtx_unlock" ||
      Name == "__unlock" || Name == "dinoforge_sched_crit_end")
    return true;
  if ((Name.contains("mutex") || Name.contains("Mutex")) &&
      (Name.contains("6unlockEv") || Name.contains("13unlock_sharedEv") ||
       Name.ends_with("unlock") || Name.contains("::unlock") ||
       Name.contains("6unlock")))
    return true;
  if ((Name.contains("Mutex") || Name.contains("RwLock") ||
       Name.contains("raw_mutex")) &&
      Name.contains("unlock"))
    return true;
  return false;
}

bool isRustMutexLockContended(StringRef Name) {
  return (Name.contains("mutex") || Name.contains("Mutex")) &&
         Name.contains("lock_contended");
}

bool isRustMutexWake(StringRef Name) {
  return (Name.contains("mutex") || Name.contains("Mutex")) &&
         (Name.ends_with("wake") || Name.contains("4wake"));
}

BasicBlock *singleNormalContinuation(BasicBlock *BB,
                                     function_ref<bool(StringRef)> CalleePred) {
  bool FoundCall = false;
  for (Instruction &I : *BB) {
    if (auto *CB = dyn_cast<CallBase>(&I)) {
      if (const Function *Callee = CB->getCalledFunction()) {
        if (CalleePred(Callee->getName())) {
          FoundCall = true;
          if (auto *Inv = dyn_cast<InvokeInst>(CB))
            return Inv->getNormalDest();
        }
      }
    }
  }
  if (!FoundCall)
    return nullptr;
  Instruction *TI = BB->getTerminator();
#if LLVM_VERSION_MAJOR >= 23
  if (auto *UB = dyn_cast<UncondBrInst>(TI))
    return UB->getSuccessor(0);
#else
  if (auto *BI = dyn_cast<BranchInst>(TI)) {
    if (BI->isUnconditional())
      return BI->getSuccessor(0);
  }
#endif
  return nullptr;
}

bool hasVectorType(const Value *V) {
  return V && V->getType()->isVectorTy();
}

bool loopHasVectorOps(const Loop *L) {
  if (MDNode *LoopID = L->getLoopID()) {
    for (const MDOperand &Op : LoopID->operands()) {
      if (MDNode *MD = dyn_cast_or_null<MDNode>(Op.get())) {
        if (MD->getNumOperands() >= 1) {
          if (auto *S = dyn_cast_or_null<MDString>(MD->getOperand(0))) {
            if (S->getString() == "llvm.loop.isvectorized")
              return true;
          }
        }
      }
    }
  }
  for (const BasicBlock *BB : L->blocks()) {
    for (const Instruction &I : *BB) {
      if (hasVectorType(&I))
        return true;
      for (const Value *Op : I.operands()) {
        if (hasVectorType(Op))
          return true;
      }
    }
  }
  return false;
}

bool loopHasNonIntrinsicCall(const Loop *L) {
  for (const BasicBlock *BB : L->blocks()) {
    for (const Instruction &I : *BB) {
      if (const auto *CB = dyn_cast<CallBase>(&I)) {
        if (isa<IntrinsicInst>(CB))
          continue;
        if (CB->isInlineAsm())
          continue;
        if (const Function *Callee = CB->getCalledFunction()) {
          StringRef Name = Callee->getName();
          if (Name.starts_with("__df_"))
            continue;
        }
        return true;
      }
    }
  }
  return false;
}

struct RuntimeDecls {
  GlobalVariable *FallbackPage = nullptr;
  GlobalVariable *CtlPtr = nullptr;
  Function *YieldThunk = nullptr;
  MDNode *ColdWeights = nullptr;
};

RuntimeDecls ensureRuntimeDecls(Module &M, bool EmitSyscall) {
  LLVMContext &Ctx = M.getContext();
  const Triple &TT = M.getTargetTriple();
  RuntimeDecls R;

  MDBuilder MDB(Ctx);
  R.ColdWeights = MDB.createBranchWeights(1, 2000000);

  // Build 128-byte PreemptControlPage fallback with version=1 (@32), struct_size=128 (@36).
  ArrayType *PageTy = ArrayType::get(Type::getInt8Ty(Ctx), DF_PREEMPT_PAGE_SIZE);
  R.FallbackPage = M.getGlobalVariable("__df_preempt_fallback_page");
  if (!R.FallbackPage) {
    SmallVector<Constant *, DF_PREEMPT_PAGE_SIZE> Bytes;
    Bytes.reserve(DF_PREEMPT_PAGE_SIZE);
    Type *I8 = Type::getInt8Ty(Ctx);
    for (uint32_t i = 0; i < DF_PREEMPT_PAGE_SIZE; ++i)
      Bytes.push_back(ConstantInt::get(I8, 0));
    // version = 1 (little-endian at offset 32)
    Bytes[32] = ConstantInt::get(I8, DF_PREEMPT_VERSION & 0xFF);
    // struct_size = 128 (little-endian at offset 36)
    Bytes[36] = ConstantInt::get(I8, DF_PREEMPT_PAGE_SIZE & 0xFF);
    Constant *Init = ConstantArray::get(PageTy, Bytes);
    R.FallbackPage = new GlobalVariable(
        M, PageTy, /*isConstant=*/false, GlobalValue::LinkOnceODRLinkage, Init,
        "__df_preempt_fallback_page");
    R.FallbackPage->setAlignment(Align(64));
  }

  PointerType *PtrTy = PointerType::getUnqual(Ctx);
  R.CtlPtr = M.getGlobalVariable("__df_preempt_ctl_ptr");
  auto TLSMode = TT.isOSBinFormatELF() ? GlobalValue::InitialExecTLSModel
                                       : GlobalValue::NotThreadLocal;
  if (!R.CtlPtr) {
    R.CtlPtr = new GlobalVariable(
        M, PtrTy, /*isConstant=*/false, GlobalValue::LinkOnceODRLinkage,
        R.FallbackPage, "__df_preempt_ctl_ptr", nullptr, TLSMode);
    R.CtlPtr->setAlignment(Align(8));
  } else if (R.CtlPtr->isDeclaration()) {
    R.CtlPtr->setLinkage(GlobalValue::LinkOnceODRLinkage);
    R.CtlPtr->setInitializer(R.FallbackPage);
    R.CtlPtr->setThreadLocalMode(TLSMode);
    R.CtlPtr->setAlignment(Align(8));
  }

  R.YieldThunk = M.getFunction("__df_yield_safepoint_thunk");
  if (!R.YieldThunk) {
    FunctionType *FTy =
        FunctionType::get(Type::getVoidTy(Ctx), {Type::getInt64Ty(Ctx)}, false);
    R.YieldThunk = Function::Create(FTy, GlobalValue::LinkOnceODRLinkage,
                                    "__df_yield_safepoint_thunk", &M);
    R.YieldThunk->addFnAttr(Attribute::NoInline);
    R.YieldThunk->addFnAttr(Attribute::Cold);
    R.YieldThunk->addFnAttr(Attribute::NoUnwind);

    BasicBlock *Entry = BasicBlock::Create(Ctx, "entry", R.YieldThunk);
    IRBuilder<> B(Entry);
    Value *Flags = R.YieldThunk->getArg(0);

    // Clear in_critical_section hint if EXIT_CRITICAL is requested, bump yield_seq_hint.
    Value *Ctl = B.CreateLoad(PtrTy, R.CtlPtr, "ctl");
    Value *ExitBit = B.CreateAnd(Flags, B.getInt64(DF_YIELD_EXIT_CRITICAL));
    Value *DoClear = B.CreateICmpNE(ExitBit, B.getInt64(0));
    Value *InCritPtr = B.CreateConstInBoundsGEP1_64(B.getInt8Ty(), Ctl,
                                                    DF_OFFSET_IN_CRIT, "incritp");
    Value *CurCrit = B.CreateLoad(B.getInt32Ty(), InCritPtr, "curcrit");
    Value *NextCrit = B.CreateSelect(DoClear, B.getInt32(0), CurCrit);
    B.CreateStore(NextCrit, InCritPtr);

    Value *SeqPtr = B.CreateConstInBoundsGEP1_64(B.getInt8Ty(), Ctl,
                                                 DF_OFFSET_YIELD_SEQ, "seqp");
    Value *CurSeq = B.CreateLoad(B.getInt64Ty(), SeqPtr, "seq");
    B.CreateStore(B.CreateAdd(CurSeq, B.getInt64(1)), SeqPtr);

    if (EmitSyscall && TT.isOSBinFormatELF() &&
        (TT.isAArch64() || TT.getArch() == Triple::x86_64)) {
      FunctionType *AsmTy =
          FunctionType::get(B.getInt64Ty(), {B.getInt64Ty()}, false);
      if (TT.isAArch64()) {
        InlineAsm *IA = InlineAsm::get(
            AsmTy, "mov x1, x30\n\tmov x8, #127\n\tsvc #0",
            "={x0},{x0},~{x1},~{x8},~{memory},~{cc}", /*hasSideEffects=*/true);
        B.CreateCall(IA, {Flags});
      } else {
        InlineAsm *IA = InlineAsm::get(
            AsmTy, "leaq (%rip), %rsi\n\tmovl $$127, %eax\n\tsyscall",
            "={rax},{rdi},~{rsi},~{rcx},~{r11},~{memory},~{cc}",
            /*hasSideEffects=*/true);
        B.CreateCall(IA, {Flags});
      }
    } else {
      // Host fallback (non-DinoForge OS tests): clear preempt_requested to avoid spinning.
      StoreInst *ClearReq = B.CreateStore(B.getInt32(0), Ctl);
      ClearReq->setAtomic(AtomicOrdering::Release);
    }

    B.CreateRetVoid();
  }

  return R;
}

void emitSafePointRecordBefore(Instruction *InsertBefore, uint32_t CostHint,
                               uint32_t SpFlags, bool IsELF) {
  if (!IsELF)
    return;
  LLVMContext &Ctx = InsertBefore->getContext();
  uint64_t Lbl = nextLabelId();
  std::string AsmStr;
  raw_string_ostream OS(AsmStr);
  OS << Lbl << ":\n\t"
     << ".pushsection .dinoforge.sched.sp,\"\",@progbits\n\t"
     << ".quad " << Lbl << "b\n\t"
     << ".long " << CostHint << "\n\t"
     << ".long " << SpFlags << "\n\t"
     << ".popsection";
  FunctionType *FTy = FunctionType::get(Type::getVoidTy(Ctx), false);
  InlineAsm *IA = InlineAsm::get(FTy, OS.str(), "", /*hasSideEffects=*/true);
  CallInst::Create(IA, {}, "", InsertBefore->getIterator());
}

void emitCritRangeMarkersInBlock(Instruction *StartBefore,
                                 Instruction *EndBefore, uint32_t CritFlags,
                                 uint32_t MaxCyclesHint, bool IsELF) {
  if (!IsELF)
    return;
  LLVMContext &Ctx = StartBefore->getContext();
  uint64_t StartLbl = nextLabelId();
  uint64_t EndLbl = StartLbl + 1;
  FunctionType *FTy = FunctionType::get(Type::getVoidTy(Ctx), false);

  std::string StartStr = std::to_string(StartLbl) + ":";
  InlineAsm *StartAsm =
      InlineAsm::get(FTy, StartStr, "", /*hasSideEffects=*/true);
  CallInst::Create(StartAsm, {}, "", StartBefore->getIterator());

  std::string EndStr;
  raw_string_ostream OS(EndStr);
  OS << EndLbl << ":\n\t"
     << ".pushsection .dinoforge.sched.crit,\"\",@progbits\n\t"
     << ".quad " << StartLbl << "b\n\t"
     << ".quad " << EndLbl << "b\n\t"
     << ".long " << CritFlags << "\n\t"
     << ".long " << MaxCyclesHint << "\n\t"
     << ".popsection";
  InlineAsm *EndAsm = InlineAsm::get(FTy, OS.str(), "", /*hasSideEffects=*/true);
  CallInst::Create(EndAsm, {}, "", EndBefore->getIterator());
}

void adjustInCritDepth(Instruction *InsertBefore, Value *CtlPtr, int32_t Delta) {
  IRBuilder<> B(InsertBefore);
  Value *InCritPtr = B.CreateConstInBoundsGEP1_64(B.getInt8Ty(), CtlPtr,
                                                  DF_OFFSET_IN_CRIT, "incritp");
  Value *Old = B.CreateLoad(B.getInt32Ty(), InCritPtr, "old_crit");
  Value *New = nullptr;
  if (Delta > 0) {
    New = B.CreateAdd(Old, B.getInt32(static_cast<uint32_t>(Delta)), "inc_crit");
  } else {
    Value *Gt0 = B.CreateICmpUGT(Old, B.getInt32(0));
    Value *Dec = B.CreateSub(Old, B.getInt32(1), "dec_crit");
    New = B.CreateSelect(Gt0, Dec, B.getInt32(0));
  }
  StoreInst *St = B.CreateStore(New, InCritPtr);
  St->setAtomic(AtomicOrdering::Release);
}

// Inserts a single branchless load of preempt_requested + conditional branch to
// an out-of-line cold YieldSafePoint thunk before InsertBefore (which must be
// in the same block, splitting the block cleanly at InsertBefore).
BasicBlock *insertPollBefore(Instruction *SplitPt, Value *CtlPtr,
                             const RuntimeDecls &R, uint64_t YieldFlags,
                             uint32_t SpCost, uint32_t SpFlags, bool IsELF) {
  LLVMContext &Ctx = SplitPt->getContext();
  BasicBlock *CurBB = SplitPt->getParent();
  BasicBlock *JoinBB = CurBB->splitBasicBlock(SplitPt, "df.sp.cont");
  // Remove unconditional branch inserted at end of CurBB; replace with poll.
  Instruction *OldBr = CurBB->getTerminator();

  BasicBlock *ColdBB =
      BasicBlock::Create(Ctx, "df.sp.cold", CurBB->getParent());
  {
    IRBuilder<> CB(ColdBB);
    CB.CreateCall(R.YieldThunk, {CB.getInt64(YieldFlags)});
    CB.CreateBr(JoinBB);
  }

  IRBuilder<> B(OldBr);
  LoadInst *Req = B.CreateLoad(B.getInt32Ty(), CtlPtr, "df.preempt.req");
  Req->setAtomic(AtomicOrdering::Monotonic);
  Req->setAlignment(Align(4));
  Value *Need = B.CreateICmpNE(Req, B.getInt32(0), "df.preempt.need");
  auto *Br = B.CreateCondBr(Need, ColdBB, JoinBB);
  Br->setMetadata(LLVMContext::MD_prof, R.ColdWeights);
  OldBr->eraseFromParent();

  // Record safe point PC right at the start of JoinBB (post-poll / post-crit).
  emitSafePointRecordBefore(&*JoinBB->getFirstInsertionPt(), SpCost, SpFlags,
                            IsELF);
  return JoinBB;
}

bool blockHasRealInstruction(const BasicBlock *BB, const Instruction *Start,
                             const Instruction *End) {
  bool Inside = false;
  for (const Instruction &I : *BB) {
    if (&I == Start)
      Inside = true;
    if (&I == End)
      break;
    if (Inside && !I.isDebugOrPseudoInst())
      return true;
  }
  return false;
}

} // namespace

PreservedAnalyses DinoForgeSchedHintsPass::run(Module &M,
                                               ModuleAnalysisManager &MAM) {
  bool Enabled = ClEnableSchedHints;
#ifndef DF_BUILD_PASS_PLUGIN
  Enabled = true; // In-tree invocation explicitly requested via -fdinoforge-sched-hints
  if (ClEnableSchedHints.getNumOccurrences() > 0 && !ClEnableSchedHints)
    Enabled = false;
#endif
  if (const char *EnvHints = std::getenv("DINOFORGE_SCHED_HINTS")) {
    if (StringRef(EnvHints) == "0" || StringRef(EnvHints) == "false")
      Enabled = false;
    else if (StringRef(EnvHints) == "1" || StringRef(EnvHints) == "true")
      Enabled = true;
  }
  if (!Enabled)
    return PreservedAnalyses::all();

  const Triple &TT = M.getTargetTriple();
  if (!TT.isAArch64() && TT.getArch() != Triple::x86_64)
    return PreservedAnalyses::all();

  bool EmitSyscall =
      Opts.EmitYieldSyscall ||
      (Opts.AutoDetectTargetSyscall && isDinoForgeTriple(TT));
  if (ClEmitSyscall.getNumOccurrences() > 0)
    EmitSyscall = ClEmitSyscall;
  else if (const char *EnvSys = std::getenv("DINOFORGE_SCHED_SYSCALL")) {
    if (StringRef(EnvSys) == "1" || StringRef(EnvSys) == "true")
      EmitSyscall = true;
  }

  RuntimeDecls R = ensureRuntimeDecls(M, EmitSyscall);
  FunctionAnalysisManager &FAM =
      MAM.getResult<FunctionAnalysisManagerModuleProxy>(M).getManager();
  PointerType *PtrTy = PointerType::getUnqual(M.getContext());

  bool AnyModified = false;
  bool SawCritSection = false;
  bool SawSafePoint = false;
  bool SawSimdLoop = false;

  SmallVector<Function *, 32> WorkList;
  for (Function &F : M) {
    if (F.isDeclaration() || F.getName().starts_with("__df_"))
      continue;
    WorkList.push_back(&F);
  }

  const bool IsELF = TT.isOSBinFormatELF();
  for (Function *F : WorkList) {
    bool FuncModified = false;
    DominatorTree &DT = FAM.getResult<DominatorTreeAnalysis>(*F);
    LoopInfo &LI = FAM.getResult<LoopAnalysis>(*F);

    // Inspect loops for SIMD classification first.
    for (Loop *TopL : LI) {
      SmallVector<Loop *, 8> Stack;
      Stack.push_back(TopL);
      while (!Stack.empty()) {
        Loop *L = Stack.pop_back_val();
        if (loopHasVectorOps(L))
          SawSimdLoop = true;
        for (Loop *Sub : *L)
          Stack.push_back(Sub);
      }
    }

    // 1. Discover lock/unlock critical-section pairs in F (call-based C/C++
    //    and inlined Rust futex Mutex fast-path cmpxchg/xchg + slow calls).
    struct LockSite {
      BasicBlock *StartBB;
      Instruction *StartAfter; // nullptr => StartBB->getFirstInsertionPt()
      CritKind Kind;
    };
    struct UnlockSite {
      Instruction *BeforeUnlock;
      Instruction *PollAnchor; // Instruction after unlock if CallInst, else nullptr
      BasicBlock *PostUnlockBB; // Normal continuation block for Invoke / futex
    };
    SmallVector<LockSite, 8> LockSites;
    SmallVector<UnlockSite, 8> UnlockSites;
    DenseMap<Instruction *, size_t> UnlockByInst;

    for (BasicBlock &BB : *F) {
      AtomicCmpXchgInst *LastCX = nullptr;
      AtomicRMWInst *LastXchgZero = nullptr;
      for (Instruction &I : BB) {
        if (auto *CX = dyn_cast<AtomicCmpXchgInst>(&I)) {
          LastCX = CX;
          continue;
        }
        if (auto *RMW = dyn_cast<AtomicRMWInst>(&I)) {
          if (RMW->getOperation() == AtomicRMWInst::Xchg) {
            if (auto *CI = dyn_cast<ConstantInt>(RMW->getValOperand())) {
              if (CI->isZero())
                LastXchgZero = RMW;
            }
          }
          continue;
        }
        if (auto *CB = dyn_cast<CallBase>(&I)) {
          if (const Function *Callee = CB->getCalledFunction()) {
            if (isUnlockCallee(Callee->getName())) {
              UnlockSite US;
              US.BeforeUnlock = CB;
              if (auto *Inv = dyn_cast<InvokeInst>(CB)) {
                US.PollAnchor = nullptr;
                US.PostUnlockBB = Inv->getNormalDest();
              } else {
                US.PollAnchor = &*std::next(CB->getIterator());
                US.PostUnlockBB = nullptr;
              }
              UnlockByInst[CB] = UnlockSites.size();
              UnlockSites.push_back(US);
            } else {
              CritKind K = classifyLockCallee(Callee->getName());
              if (K != CritKind::None) {
                if (auto *Inv = dyn_cast<InvokeInst>(CB))
                  LockSites.push_back({Inv->getNormalDest(), nullptr, K});
                else
                  LockSites.push_back({&BB, CB, K});
              }
            }
          }
        }
      }

      Instruction *TI = BB.getTerminator();
      BasicBlock *Succ0 = nullptr;
      BasicBlock *Succ1 = nullptr;
#if LLVM_VERSION_MAJOR >= 23
      if (auto *CB = dyn_cast<CondBrInst>(TI)) {
        Succ0 = CB->getSuccessor(0);
        Succ1 = CB->getSuccessor(1);
      }
#else
      if (auto *BI = dyn_cast<BranchInst>(TI)) {
        if (BI->isConditional()) {
          Succ0 = BI->getSuccessor(0);
          Succ1 = BI->getSuccessor(1);
        }
      }
#endif
      if (Succ0 && Succ1) {
        if (LastCX) {
          if (singleNormalContinuation(Succ0, isRustMutexLockContended) == Succ1)
            LockSites.push_back({Succ1, nullptr, CritKind::Mutex});
          else if (singleNormalContinuation(Succ1, isRustMutexLockContended) == Succ0)
            LockSites.push_back({Succ0, nullptr, CritKind::Mutex});
        }
        if (LastXchgZero) {
          BasicBlock *PostBB = nullptr;
          if (singleNormalContinuation(Succ0, isRustMutexWake) == Succ1)
            PostBB = Succ1;
          else if (singleNormalContinuation(Succ1, isRustMutexWake) == Succ0)
            PostBB = Succ0;
          if (PostBB) {
            UnlockSite US;
            US.BeforeUnlock = LastXchgZero;
            US.PollAnchor = nullptr;
            US.PostUnlockBB = PostBB;
            UnlockByInst[LastXchgZero] = UnlockSites.size();
            UnlockSites.push_back(US);
          }
        }
      }
    }

    // Load __df_preempt_ctl_ptr lazily in F's entry block if F gets instrumented.
    LoadInst *CtlPtr = nullptr;
    auto getOrInsertCtlPtr = [&]() -> Value * {
      if (CtlPtr)
        return CtlPtr;
      IRBuilder<> EB(&F->getEntryBlock(), F->getEntryBlock().getFirstInsertionPt());
      CtlPtr = EB.CreateLoad(PtrTy, R.CtlPtr, "df.ctl.ptr");
      return CtlPtr;
    };

    SmallPtrSet<BasicBlock *, 32> CritBlocks;
    SmallVector<Instruction *, 8> PostUnlockPollPts;

    for (const LockSite &LS : LockSites) {
      BasicBlock *StartBB = LS.StartBB;
      Instruction *StartAfter = LS.StartAfter;

      // Check for same-block unlock first (only when StartAfter is inside StartBB).
      UnlockSite *SameBBUnlock = nullptr;
      if (StartAfter) {
        for (auto It = std::next(StartAfter->getIterator()), E = StartBB->end();
             It != E; ++It) {
          auto FIt = UnlockByInst.find(&*It);
          if (FIt != UnlockByInst.end()) {
            SameBBUnlock = &UnlockSites[FIt->second];
            break;
          }
        }
      }

      uint32_t CFlags = (LS.Kind == CritKind::Spinlock) ? DF_SCHED_CRIT_SPINLOCK
                        : (LS.Kind == CritKind::Allocator)
                            ? DF_SCHED_CRIT_ALLOCATOR
                            : DF_SCHED_CRIT_SPINLOCK;

      if (SameBBUnlock) {
        Value *Ctl = getOrInsertCtlPtr();
        Instruction *AfterLock = &*std::next(StartAfter->getIterator());
        adjustInCritDepth(AfterLock, Ctl, +1);
        adjustInCritDepth(SameBBUnlock->BeforeUnlock, Ctl, -1);

        emitCritRangeMarkersInBlock(AfterLock, SameBBUnlock->BeforeUnlock,
                                    CFlags, 500, IsELF);
        CritBlocks.insert(StartBB);
        if (SameBBUnlock->PollAnchor)
          PostUnlockPollPts.push_back(SameBBUnlock->PollAnchor);
        else if (SameBBUnlock->PostUnlockBB &&
                 !SameBBUnlock->PostUnlockBB->isEHPad())
          PostUnlockPollPts.push_back(
              &*SameBBUnlock->PostUnlockBB->getFirstInsertionPt());
        SawCritSection = true;
        FuncModified = true;
        AnyModified = true;
        continue;
      }

      // Multi-block critical section: forward reachability from StartBB stopping
      // at unlocks, intersected with backward reachability from reached unlocks.
      SmallPtrSet<BasicBlock *, 32> Fwd;
      SmallVector<BasicBlock *, 16> Queue;
      SmallVector<UnlockSite *, 8> MatchedUnlocks;
      Fwd.insert(StartBB);
      Queue.push_back(StartBB);
      while (!Queue.empty() && Fwd.size() < 64) {
        BasicBlock *Cur = Queue.pop_back_val();
        UnlockSite *FirstUnlock = nullptr;
        auto It = (Cur == StartBB && StartAfter)
                      ? std::next(StartAfter->getIterator())
                      : Cur->begin();
        for (; It != Cur->end(); ++It) {
          auto FIt = UnlockByInst.find(&*It);
          if (FIt != UnlockByInst.end()) {
            FirstUnlock = &UnlockSites[FIt->second];
            break;
          }
        }
        if (FirstUnlock) {
          MatchedUnlocks.push_back(FirstUnlock);
          continue; // stop expanding past unlock
        }
        for (BasicBlock *Succ : successors(Cur)) {
          if (!Succ->isEHPad() && Fwd.insert(Succ).second)
            Queue.push_back(Succ);
        }
      }

      if (MatchedUnlocks.empty())
        continue;

      SmallPtrSet<BasicBlock *, 32> Bwd;
      for (UnlockSite *U : MatchedUnlocks) {
        BasicBlock *UBB = U->BeforeUnlock->getParent();
        if (Bwd.insert(UBB).second)
          Queue.push_back(UBB);
      }
      while (!Queue.empty()) {
        BasicBlock *Cur = Queue.pop_back_val();
        if (Cur == StartBB)
          continue;
        for (BasicBlock *Pred : predecessors(Cur)) {
          if (Fwd.count(Pred) && Bwd.insert(Pred).second)
            Queue.push_back(Pred);
        }
      }

      Value *Ctl = getOrInsertCtlPtr();
      Instruction *StartPt = StartAfter
                                 ? &*std::next(StartAfter->getIterator())
                                 : &*StartBB->getFirstInsertionPt();
      adjustInCritDepth(StartPt, Ctl, +1);

      for (BasicBlock *CBB : Bwd) {
        CritBlocks.insert(CBB);
        Instruction *Beg =
            (CBB == StartBB) ? StartPt : &*CBB->getFirstInsertionPt();
        Instruction *End = CBB->getTerminator();
        UnlockSite *LocalUnlock = nullptr;
        for (UnlockSite *U : MatchedUnlocks) {
          if (U->BeforeUnlock->getParent() == CBB) {
            LocalUnlock = U;
            break;
          }
        }
        if (LocalUnlock) {
          adjustInCritDepth(LocalUnlock->BeforeUnlock, Ctl, -1);
          End = LocalUnlock->BeforeUnlock;
          if (!CBB->isEHPad()) {
            if (LocalUnlock->PollAnchor)
              PostUnlockPollPts.push_back(LocalUnlock->PollAnchor);
            else if (LocalUnlock->PostUnlockBB &&
                     !LocalUnlock->PostUnlockBB->isEHPad())
              PostUnlockPollPts.push_back(
                  &*LocalUnlock->PostUnlockBB->getFirstInsertionPt());
          }
        }
        if (Beg != End && blockHasRealInstruction(CBB, Beg, End)) {
          emitCritRangeMarkersInBlock(Beg, End, CFlags, 500, IsELF);
        }
      }
      SawCritSection = true;
      FuncModified = true;
      AnyModified = true;
    }

    // Insert post-unlock safe-point polls strictly AFTER crit_end / release.
    SmallPtrSet<BasicBlock *, 16> PolledPostBBs;
    for (Instruction *PollPt : PostUnlockPollPts) {
      if (!PollPt || PollPt->getParent()->isEHPad())
        continue;
      if (!PolledPostBBs.insert(PollPt->getParent()).second)
        continue;
      Value *Ctl = getOrInsertCtlPtr();
      insertPollBefore(PollPt, Ctl, R,
                       DF_YIELD_EXIT_CRITICAL | DF_YIELD_ACK_PREEMPT,
                       /*SpCost=*/0,
                       DF_SCHED_SP_CALL_RETURN | DF_SCHED_SP_EPOCH_BOUNDARY,
                       IsELF);
      SawSafePoint = true;
      FuncModified = true;
      AnyModified = true;
    }

    // 2. Outer loop back-edge polling (ZERO instrumentation inside inner SIMD loops).
    if (!LI.empty()) {
      // Recompute DT & LI only if post-unlock splits mutated this function's CFG.
      if (FuncModified) {
        DT.recalculate(*F);
        LI.releaseMemory();
        LI.analyze(DT);
      }

      struct BackedgeTarget {
        BasicBlock *Latch;
        BasicBlock *Header;
      };
      SmallVector<BackedgeTarget, 8> LoopBackedges;

      for (Loop *TopL : LI) {
        SmallVector<Loop *, 8> Work;
        Work.push_back(TopL);
        while (!Work.empty()) {
          Loop *L = Work.pop_back_val();
          bool HasSubLoops = !L->getSubLoops().empty();
          bool IsInnermost = L->isInnermost();
          bool Skip = false;

          if (IsInnermost) {
            // Never instrument tight inner SIMD / vector / compute loops!
            if (L->getParentLoop() != nullptr || loopHasVectorOps(L) ||
                !loopHasNonIntrinsicCall(L)) {
              Skip = true;
            }
          }

          BasicBlock *Header = L->getHeader();
          if (!Skip && !CritBlocks.count(Header)) {
            for (BasicBlock *Pred : predecessors(Header)) {
              if (L->contains(Pred) && !CritBlocks.count(Pred)) {
                Instruction *TI = Pred->getTerminator();
#if LLVM_VERSION_MAJOR >= 23
                if (isa<CondBrInst, UncondBrInst, SwitchInst>(TI))
#else
                if (isa<BranchInst, SwitchInst>(TI))
#endif
                  LoopBackedges.push_back({Pred, Header});
              }
            }
          }

          if (HasSubLoops) {
            for (Loop *Sub : *L)
              Work.push_back(Sub);
          }
        }
      }

      for (const BackedgeTarget &BT : LoopBackedges) {
        BasicBlock *EdgeBB = SplitEdge(BT.Latch, BT.Header, &DT, &LI);
        if (!EdgeBB)
          continue;
        Value *Ctl = getOrInsertCtlPtr();
        insertPollBefore(EdgeBB->getTerminator(), Ctl, R, DF_YIELD_ACK_PREEMPT,
                         /*SpCost=*/1, DF_SCHED_SP_LOOP_BACKEDGE, IsELF);
        SawSafePoint = true;
        FuncModified = true;
        AnyModified = true;
      }
    }
  }

  // 3. Emit module-level `.dinoforge.sched.meta` descriptor if any hints/loops exist.
  if (IsELF &&
      (AnyModified || SawSimdLoop || ClEnableSchedHints.getNumOccurrences() > 0)) {
    uint32_t WClass = Opts.WorkloadClass;
    if (ClWorkloadClass.getNumOccurrences() > 0)
      WClass = ClWorkloadClass;
    if (WClass == DF_WORKLOAD_UNSPECIFIED) {
      if (SawCritSection)
        WClass = DF_WORKLOAD_LATENCY_CRITICAL;
      else if (SawSimdLoop)
        WClass = DF_WORKLOAD_THROUGHPUT_COMPUTE;
      else if (SawSafePoint)
        WClass = DF_WORKLOAD_THROUGHPUT_COMPUTE;
    }

    uint32_t GraceNs =
        (ClGraceHintNs.getNumOccurrences() > 0) ? ClGraceHintNs : Opts.GraceHintNs;
    uint32_t Flags = DF_SCHED_FLAG_COOP_YIELD;
    if (SawCritSection)
      Flags |= DF_SCHED_FLAG_CRITICAL_SECTIONS;
    if (SawSafePoint)
      Flags |= DF_SCHED_FLAG_HAS_SAFE_POINTS;

    std::string MetaAsm;
    raw_string_ostream OS(MetaAsm);
    OS << ".pushsection .dinoforge.sched.meta,\"\",@progbits\n"
       << "\t.long " << WClass << "\n"
       << "\t.long " << GraceNs << "\n"
       << "\t.long " << Flags << "\n"
       << ".popsection\n";
    M.appendModuleInlineAsm(OS.str());
    AnyModified = true;
  }

  return AnyModified ? PreservedAnalyses::none() : PreservedAnalyses::all();
}

#ifdef DF_BUILD_PASS_PLUGIN
extern "C" LLVM_ATTRIBUTE_WEAK ::llvm::PassPluginLibraryInfo
llvmGetPassPluginInfo() {
  return {LLVM_PLUGIN_API_VERSION, "DinoForgeSchedHints", "v1.0",
          [](PassBuilder &PB) {
            PB.registerPipelineParsingCallback(
                [](StringRef Name, ModulePassManager &MPM,
                   ArrayRef<PassBuilder::PipelineElement>) {
                  if (Name == "dinoforge-sched-hints") {
                    MPM.addPass(DinoForgeSchedHintsPass());
                    return true;
                  }
                  return false;
                });
            PB.registerOptimizerLastEPCallback(
                [](ModulePassManager &MPM, OptimizationLevel,
                   ThinOrFullLTOPhase) {
                  MPM.addPass(DinoForgeSchedHintsPass());
                });
          }};
}
#endif
