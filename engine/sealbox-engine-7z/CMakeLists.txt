# SPDX-License-Identifier: Apache-2.0 OR MIT
# Applies to the SealBox adapter. The dynamically loaded 7-Zip library has its own license.
cmake_minimum_required(VERSION 3.20)
project(sealbox_engine_7z VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

option(SEALBOX_ENABLE_UNRAR "Enable UnRAR/RAR5 format support in full release flavor" ON)

add_library(sealbox_engine_7z STATIC
    src/sealbox_7z.cpp
    src/platform_fs.cpp
    src/streams.cpp
    src/callbacks.cpp
    src/archive_write.cpp
)

target_include_directories(sealbox_engine_7z
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<INSTALL_INTERFACE:include>
)

target_compile_definitions(sealbox_engine_7z
    PRIVATE
        $<$<BOOL:${SEALBOX_ENABLE_UNRAR}>:SEALBOX_ENABLE_UNRAR=1>
        $<$<NOT:$<BOOL:${WIN32}>>:_FILE_OFFSET_BITS=64>
)

if (WIN32)
    target_link_libraries(sealbox_engine_7z PRIVATE oleaut32)
else()
    target_link_libraries(sealbox_engine_7z PRIVATE ${CMAKE_DL_LIBS})
endif()

if (MSVC)
    target_compile_options(sealbox_engine_7z PRIVATE /W4 /utf-8 /O2 /EHsc)
else()
    target_compile_options(sealbox_engine_7z PRIVATE -Wall -Wextra -fvisibility=hidden -O3)
endif()

install(TARGETS sealbox_engine_7z
    ARCHIVE DESTINATION lib
    LIBRARY DESTINATION lib
)
install(FILES include/sealbox_7z.h DESTINATION include)
