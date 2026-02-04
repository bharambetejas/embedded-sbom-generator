cmake_minimum_required(VERSION 3.15)

project(HealthcareDevice VERSION 1.0.0 LANGUAGES C CXX)

# Set C++ standard
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# Set compiler (typical for STM32 Cortex-M4)
# Normally would be set via toolchain file
# set(CMAKE_C_COMPILER arm-none-eabi-gcc)
# set(CMAKE_CXX_COMPILER arm-none-eabi-g++)

# Add executable
add_executable(healthcare_device
    src/main.cpp
    src/sensor.cpp
    src/display.cpp
)

# Include directories
target_include_directories(healthcare_device PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${CMAKE_CURRENT_SOURCE_DIR}/lib/freertos/include
)

# Link libraries
# target_link_libraries(healthcare_device
#     freertos
#     lwip
# )

# Compiler flags for ARM Cortex-M4
# set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -mcpu=cortex-m4 -mthumb -mfloat-abi=hard -mfpu=fpv4-sp-d16")
# set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -mcpu=cortex-m4 -mthumb -mfloat-abi=hard -mfpu=fpv4-sp-d16")

# Generate compilation database
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
