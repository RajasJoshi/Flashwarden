# SPDX-License-Identifier: Apache-2.0
# Demo CMake project for Flashwarden's `scan --cmake` and `check --cmake`.
# Configure: cmake -B cmake-build -DCMAKE_TOOLCHAIN_FILE=cmake/gcc-arm-none-eabi.cmake
# (the Makefile builds in build/, so CMake gets its own folder)
cmake_minimum_required(VERSION 3.20)
project(f3-demo C ASM)

# Flashwarden reads the compile commands of the build.
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
set(CMAKE_C_STANDARD 11)
set(CMAKE_C_EXTENSIONS ON)
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE MinSizeRel)
endif()

set(MCU_FLAGS -mcpu=cortex-m4 -mthumb -mfpu=fpv4-sp-d16 -mfloat-abi=hard)
add_compile_options(${MCU_FLAGS}
  $<$<COMPILE_LANGUAGE:C>:-Wall> $<$<COMPILE_LANGUAGE:C>:-ffunction-sections>
  $<$<COMPILE_LANGUAGE:C>:-fdata-sections> $<$<COMPILE_LANGUAGE:C>:-fstack-usage>)
add_compile_definitions(USE_FULL_LL_DRIVER STM32F303xE)

add_library(ringbuf STATIC third_party/ringbuf/ringbuf.c)
target_include_directories(ringbuf PUBLIC third_party/ringbuf)

add_executable(f3-demo Core/Src/main.c Core/Src/led.c Core/Startup/startup_stm32f303retx.s)
set_target_properties(f3-demo PROPERTIES SUFFIX .elf)
target_include_directories(f3-demo PRIVATE Core/Inc)
target_link_libraries(f3-demo PRIVATE ringbuf)
# The linker map tells Flashwarden what reached the image.
target_link_options(f3-demo PRIVATE ${MCU_FLAGS}
  -T${CMAKE_SOURCE_DIR}/STM32F303RETX_FLASH.ld --specs=nano.specs --specs=nosys.specs
  -Wl,-Map=$<TARGET_FILE_DIR:f3-demo>/f3-demo.map -Wl,--gc-sections -static
  -Wl,--start-group -lc -lm -Wl,--end-group)
add_custom_command(TARGET f3-demo POST_BUILD
  COMMAND ${CMAKE_OBJCOPY} -O binary $<TARGET_FILE:f3-demo> $<TARGET_FILE_DIR:f3-demo>/f3-demo.bin)
