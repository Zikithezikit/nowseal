cmake_minimum_required(VERSION 3.22)

# One file, two uses: an ESP-IDF component on the chip, a normal CMake project on the PC.
if(ESP_PLATFORM)
    idf_component_register(SRC_DIRS src src/esp
                           INCLUDE_DIRS include
                           PRIV_INCLUDE_DIRS src third_party/mlkem-native/mlkem
                           REQUIRES esp_common
                           PRIV_REQUIRES esp_wifi nvs_flash esp_partition esp_timer esp_event esp_hw_support)
    return()
endif()

project(nowseal C CXX)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(NOWSEAL_SANITIZE "Build with the address and undefined behaviour sanitizers" ON)
if(NOWSEAL_SANITIZE)
    add_compile_options(-fsanitize=address,undefined -fno-sanitize-recover=all)
    add_link_options(-fsanitize=address,undefined)
endif()

find_package(PkgConfig REQUIRED)
pkg_check_modules(SODIUM REQUIRED IMPORTED_TARGET libsodium>=1.0.18)

add_library(nowseal_options INTERFACE)
target_compile_options(nowseal_options INTERFACE
                       $<$<COMPILE_LANGUAGE:CXX>:-Wall -Wextra -Wconversion -Wshadow -Werror>)
target_include_directories(nowseal_options INTERFACE src src/esp)
target_include_directories(nowseal_options SYSTEM INTERFACE third_party/mlkem-native/mlkem)
target_link_libraries(nowseal_options INTERFACE PkgConfig::SODIUM)

file(GLOB sources CONFIGURE_DEPENDS src/*.cpp)
add_library(nowseal_core ${sources} src/esp/peer_list.cpp src/mlkem.c)
target_link_libraries(nowseal_core PUBLIC nowseal_options)

enable_testing()
file(GLOB tests CONFIGURE_DEPENDS tests/test_*.cpp)
foreach(source ${tests})
    cmake_path(GET source STEM name)
    add_executable(${name} ${source})
    target_link_libraries(${name} PRIVATE nowseal_core)
    add_test(NAME ${name} COMMAND ${name})
endforeach()

# The same known answers with the ML-KEM buffers on the stack.
add_executable(test_crypto_stack tests/test_crypto.cpp src/crypto.cpp src/kem.cpp src/mlkem.c)
target_compile_definitions(test_crypto_stack PRIVATE NOWSEAL_MLKEM_STACK)
target_link_libraries(test_crypto_stack PRIVATE nowseal_options)
add_test(NAME test_crypto_stack COMMAND test_crypto_stack)
