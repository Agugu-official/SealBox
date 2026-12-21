cmake_minimum_required(VERSION 3.20)
project(sealbox_windows_shell VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if (MSVC)
    # Compile with /MT so libvcruntime + libcpmt are statically linked (zero MSVCP140/VCRUNTIME140 deps).
    set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
    # Avoid pulling MSVC STL's ~14 KB AVX/SSE vector_algorithms lookup tables into <100 KB COM shell DLLs.
    add_compile_definitions(_USE_STD_VECTOR_ALGORITHMS=0)
endif()

enable_testing()

# Pure C++17 menu/protocol logic library (zero Win32/HMENU/COM dependency).
# Compiles on all hosts so unit tests and future IExplorerCommand wrappers share it cleanly.
add_library(sealbox_shell_logic STATIC
    src/menu_logic.cpp
)

target_include_directories(sealbox_shell_logic
    PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/src
)

if (MSVC)
    target_compile_options(sealbox_shell_logic PRIVATE
        /W4
        /utf-8
        /EHsc
        /GR-
        $<$<CONFIG:Release>:/O1;/Ob1;/GF;/GL;/Gy;/Gw>
        $<$<CONFIG:MinSizeRel>:/O1;/Ob1;/GF;/GL;/Gy;/Gw>
    )
    target_link_options(sealbox_shell_logic INTERFACE
        $<$<CONFIG:Release>:/LTCG>
        $<$<CONFIG:MinSizeRel>:/LTCG>
    )
else()
    target_compile_options(sealbox_shell_logic PRIVATE -Wall -Wextra -Wpedantic)
endif()

# Pure C++17 thumbnail cover selection & Stored-ZIP fallback library (zero Win32/COM/WIC dependency).
add_library(sealbox_thumb_logic STATIC
    src/thumb_logic.cpp
)

target_include_directories(sealbox_thumb_logic
    PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/src
)

if (MSVC)
    target_compile_options(sealbox_thumb_logic PRIVATE
        /W4
        /utf-8
        /EHsc
        /GR-
        $<$<CONFIG:Release>:/O1;/Ob1;/GF;/GL;/Gy;/Gw>
        $<$<CONFIG:MinSizeRel>:/O1;/Ob1;/GF;/GL;/Gy;/Gw>
    )
    target_link_options(sealbox_thumb_logic INTERFACE
        $<$<CONFIG:Release>:/LTCG>
        $<$<CONFIG:MinSizeRel>:/LTCG>
    )
else()
    target_compile_options(sealbox_thumb_logic PRIVATE -Wall -Wextra -Wpedantic)
endif()

# Standalone C++17 unit test executable for menu/protocol/drag-drop logic (+ COM smoke test on Windows).
add_executable(sealbox_shell_tests
    tests/shell_logic_test.cpp
)
target_link_libraries(sealbox_shell_tests PRIVATE sealbox_shell_logic)
if (MSVC)
    target_compile_options(sealbox_shell_tests PRIVATE
        /W4
        /utf-8
        /EHsc
        /GR-
        $<$<CONFIG:Release>:/O1;/Ob1;/GF;/GL;/Gy;/Gw>
        $<$<CONFIG:MinSizeRel>:/O1;/Ob1;/GF;/GL;/Gy;/Gw>
    )
    target_link_options(sealbox_shell_tests PRIVATE
        $<$<CONFIG:Release>:/LTCG;/OPT:REF;/OPT:ICF>
        $<$<CONFIG:MinSizeRel>:/LTCG;/OPT:REF;/OPT:ICF>
    )
else()
    target_compile_options(sealbox_shell_tests PRIVATE -Wall -Wextra -Wpedantic)
endif()

add_test(NAME sealbox_shell_logic_tests COMMAND sealbox_shell_tests)

# Standalone C++17 unit test executable for thumbnail cover logic (+ live COM smoke test on Windows).
add_executable(sealbox_thumb_tests
    tests/thumb_provider_test.cpp
)
target_link_libraries(sealbox_thumb_tests PRIVATE sealbox_thumb_logic)
if (MSVC)
    target_compile_options(sealbox_thumb_tests PRIVATE
        /W4
        /utf-8
        /EHsc
        /GR-
        $<$<CONFIG:Release>:/O1;/Ob1;/GF;/GL;/Gy;/Gw>
        $<$<CONFIG:MinSizeRel>:/O1;/Ob1;/GF;/GL;/Gy;/Gw>
    )
    target_link_options(sealbox_thumb_tests PRIVATE
        $<$<CONFIG:Release>:/LTCG;/OPT:REF;/OPT:ICF>
        $<$<CONFIG:MinSizeRel>:/LTCG;/OPT:REF;/OPT:ICF>
    )
else()
    target_compile_options(sealbox_thumb_tests PRIVATE -Wall -Wextra -Wpedantic)
endif()

add_test(NAME sealbox_thumb_provider_tests COMMAND sealbox_thumb_tests)

if (WIN32)
    # 1. Context menu & Right-Drag handler COM DLL (`sealbox_shell.dll`, strictly < 100 KB).
    add_library(sealbox_shell SHARED
        src/dllmain.cpp
        src/context_menu.cpp
        src/sealbox_shell.def
        src/version.rc
    )

    target_include_directories(sealbox_shell PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/src
    )

    target_compile_definitions(sealbox_shell PRIVATE
        UNICODE
        _UNICODE
        WIN32_LEAN_AND_MEAN
        NOMINMAX
        STRICT
    )

    target_link_libraries(sealbox_shell PRIVATE
        sealbox_shell_logic
        shell32
        ole32
        advapi32
        user32
        gdi32
    )

    set_target_properties(sealbox_shell PROPERTIES
        PREFIX ""
        OUTPUT_NAME "sealbox_shell"
    )

    if (MSVC)
        target_compile_options(sealbox_shell PRIVATE
            /W4
            /utf-8
            /EHsc
            /GR-
            $<$<CONFIG:Release>:/O1;/Ob1;/GF;/GL;/Gy;/Gw>
            $<$<CONFIG:MinSizeRel>:/O1;/Ob1;/GF;/GL;/Gy;/Gw>
        )
        # Hybrid static VC runtime (libvcruntime + libcpmt) + Windows 10/11 inbox UCRT (ucrt.lib).
        # Keeps zero MSVCP140.dll / VCRUNTIME140*.dll dependencies while staying strictly < 100 KB.
        target_link_options(sealbox_shell PRIVATE
            $<$<CONFIG:Debug>:/NODEFAULTLIB:libucrtd.lib>
            $<$<NOT:$<CONFIG:Debug>>:/NODEFAULTLIB:libucrt.lib>
            $<$<CONFIG:Release>:/LTCG;/OPT:REF;/OPT:ICF;/DEBUG:NONE>
            $<$<CONFIG:MinSizeRel>:/LTCG;/OPT:REF;/OPT:ICF;/DEBUG:NONE>
        )
        target_link_libraries(sealbox_shell PRIVATE
            $<$<CONFIG:Debug>:ucrtd.lib>
            $<$<NOT:$<CONFIG:Debug>>:ucrt.lib>
        )
    else()
        target_compile_options(sealbox_shell PRIVATE -Wall -Wextra -Os -ffunction-sections -fdata-sections)
        target_link_options(sealbox_shell PRIVATE -Wl,--gc-sections)
    endif()

    target_link_libraries(sealbox_shell_tests PRIVATE ole32 user32 shell32)
    add_dependencies(sealbox_shell_tests sealbox_shell)

    # 2. Opt-in Archive Cover Thumbnail Provider COM DLL (`sealbox_thumb.dll`, strictly < 100 KB).
    add_library(sealbox_thumb SHARED
        src/thumb_dllmain.cpp
        src/thumb_provider.cpp
        src/sealbox_thumb.def
        src/thumb_version.rc
    )

    target_include_directories(sealbox_thumb PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/src
    )

    target_compile_definitions(sealbox_thumb PRIVATE
        UNICODE
        _UNICODE
        WIN32_LEAN_AND_MEAN
        NOMINMAX
        STRICT
    )

    target_link_libraries(sealbox_thumb PRIVATE
        sealbox_thumb_logic
        ole32
        oleaut32
        advapi32
        gdi32
        windowscodecs
    )

    set_target_properties(sealbox_thumb PROPERTIES
        PREFIX ""
        OUTPUT_NAME "sealbox_thumb"
    )

    if (MSVC)
        target_compile_options(sealbox_thumb PRIVATE
            /W4
            /utf-8
            /EHsc
            /GR-
            $<$<CONFIG:Release>:/O1;/Ob1;/GF;/GL;/Gy;/Gw>
            $<$<CONFIG:MinSizeRel>:/O1;/Ob1;/GF;/GL;/Gy;/Gw>
        )
        # Same hybrid static VC runtime + Win10/11 inbox UCRT for zero external VC++ Redist deps.
        target_link_options(sealbox_thumb PRIVATE
            $<$<CONFIG:Debug>:/NODEFAULTLIB:libucrtd.lib>
            $<$<NOT:$<CONFIG:Debug>>:/NODEFAULTLIB:libucrt.lib>
            $<$<CONFIG:Release>:/LTCG;/OPT:REF;/OPT:ICF;/DEBUG:NONE>
            $<$<CONFIG:MinSizeRel>:/LTCG;/OPT:REF;/OPT:ICF;/DEBUG:NONE>
        )
        target_link_libraries(sealbox_thumb PRIVATE
            $<$<CONFIG:Debug>:ucrtd.lib>
            $<$<NOT:$<CONFIG:Debug>>:ucrt.lib>
        )
    else()
        target_compile_options(sealbox_thumb PRIVATE -Wall -Wextra -Os -ffunction-sections -fdata-sections)
        target_link_options(sealbox_thumb PRIVATE -Wl,--gc-sections)
    endif()

    target_link_libraries(sealbox_thumb_tests PRIVATE ole32 gdi32)
    add_dependencies(sealbox_thumb_tests sealbox_thumb)
else()
    message(STATUS "Non-Windows host detected: skipping Windows COM DLL targets (building portable logic & unit tests only).")
endif()
