#ifndef V8_BASE_PLATFORM_PLATFORM_DINOFORGE_H_
#define V8_BASE_PLATFORM_PLATFORM_DINOFORGE_H_

#include <stddef.h>
#include <stdint.h>

namespace v8 {
namespace base {

void DinoForgeWxBeginWriteRange(uintptr_t addr, size_t size);
void DinoForgeWxEndWriteRange(uintptr_t addr, size_t size);
void DinoForgeWxClearRange(uintptr_t addr, size_t size);
int DinoForgeWxApplyExecProtect(uintptr_t addr, size_t size);
bool DinoForgeIsMainThread();
void* DinoForgeMainThreadStackStart();
void DinoForgeTrackMmap(void* addr, size_t size);
int DinoForgeMunmapSafe(void* addr, size_t size);

}  // namespace base
}  // namespace v8

#endif  // V8_BASE_PLATFORM_PLATFORM_DINOFORGE_H_
