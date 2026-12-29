cmake_minimum_required(VERSION 3.28)
project(dinoforge_cpp_app VERSION 0.1.0 LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

include(DinoForgeLoom)
include(DinoForgePackage)

add_loom_shader(
  TARGET dinoforge_cpp_app_shaders
  SOURCES shaders/compute.loom
)

add_executable(dinoforge-cpp-app
  src/main.cpp
)

target_link_loom_shaders(dinoforge-cpp-app dinoforge_cpp_app_shaders)

dinoforge_add_app(
  TARGET dinoforge-cpp-app
  APP_ID "org.dinoforge.dinoforge-cpp-app"
  DISPLAY_NAME "dinoforge-cpp-app"
  CATEGORY "utilities"
  PUBLISHER "org.dinoforge.dev"
  PERMISSIONS fs gpu window
  ALLOW_PATHS "/workspace" "/tmp"
  ALLOW_DEVICES "gpu0"
  MAX_VMO_MIB 256
)

dinoforge_package(
  TARGET dinoforge-cpp-app
  NAME "dinoforge-cpp-app"
  VERSION "${PROJECT_VERSION}"
  PUBLISHER "org.dinoforge.dev"
  DESCRIPTION "DinoForgeOS C++23 & Loom GPU application"
  MANIFEST "${CMAKE_CURRENT_SOURCE_DIR}/Package.toml"
  SHADER_TARGETS dinoforge_cpp_app_shaders
)
