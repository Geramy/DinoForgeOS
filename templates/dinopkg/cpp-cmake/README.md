# dinoforge-cpp-app (C++23 + CMake + DinoPkg)

## Configure & Build for DinoForgeOS

```bash
cmake -S . -B build -G Ninja \
  -DCMAKE_TOOLCHAIN_FILE=/path/to/DinoForgeOS/ports/cmake/toolchains/dinoforge-aarch64.cmake \
  -DCMAKE_MODULE_PATH=/path/to/DinoForgeOS/ports/cmake/Modules
cmake --build build
```

## Validate, Pack, and Submit `.dpk`

```bash
cmake --build build --target dpk-check
cmake --build build --target dpk
cmake --build build --target dpk-submit
```
