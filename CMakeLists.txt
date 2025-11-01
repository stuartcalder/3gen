cmake_minimum_required(VERSION 3.13)
project(3gen LANGUAGES C)

# Project and build defaults
set(CMAKE_C_STANDARD 17)
set(CMAKE_C_STANDARD_REQUIRED ON)
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

# Options that mirror meson options used in the original build
option(SSC_static "Link SSC statically" OFF)
option(SSC_mlock "Enable SSC mlock feature" OFF)
option(NATIVE_OPTIMIZE "Enable -march=native when supported" OFF)
option(STRICT_ARG_PROCESSING "Enable strict argument processing define" OFF)

# Source files
set(SRC_FILES
  CommandLineArg.c
  Threegen.c
  Main.c
)

# Platform and compiler detection
if (CMAKE_SYSTEM_NAME STREQUAL "Windows")
  set(IS_WINDOWS TRUE)
else()
  set(IS_WINDOWS FALSE)
endif()

if (CMAKE_C_COMPILER_ID STREQUAL "GNU" OR CMAKE_C_COMPILER_ID STREQUAL "Clang")
  set(IS_GCC_COMPATIBLE TRUE)
else()
  set(IS_GCC_COMPATIBLE FALSE)
endif()

# Sanity checks similar to meson assertions
set(_UNIXLIKE_OPERATING_SYSTEMS "OpenBSD;FreeBSD;NetBSD;Darwin;Linux")
list(FIND _UNIXLIKE_OPERATING_SYSTEMS ${CMAKE_SYSTEM_NAME} _is_unixlike)
if (NOT _is_unixlike EQUAL -1)
  set(IS_UNIXLIKE TRUE)
else()
  set(IS_UNIXLIKE FALSE)
endif()

set(_SUPPORTED_COMPILERS "GNU;Clang;MSVC")
if (NOT "${CMAKE_C_COMPILER_ID}" IN_LIST _SUPPORTED_COMPILERS AND NOT CMAKE_C_COMPILER_ID STREQUAL "MSVC")
  # Allow MSVC explicitly; keep check but do not fail the configure in CMake
endif()

# Compile flags and definitions
set(lang_defines "")
set(gcc_compatible_flags "-fvisibility=hidden" "-fstrict-aliasing" "-Wall" "-funroll-loops")

if (SSC_static)
  list(APPEND lang_defines "SSC_EXTERN_STATIC_LIB")
endif()

# LTO: avoid on NetBSD or when using clang in original meson logic
if (NOT CMAKE_SYSTEM_NAME STREQUAL "NetBSD" AND NOT CMAKE_C_COMPILER_ID STREQUAL "Clang")
  list(APPEND gcc_compatible_flags "-flto")
endif()

# Darwin-specific define for memset_s
if (CMAKE_SYSTEM_NAME STREQUAL "Darwin")
  list(APPEND lang_defines "__STDC_WANT_LIB_EXT1__=1")
endif()

if (IS_UNIXLIKE AND NATIVE_OPTIMIZE)
  list(APPEND lang_defines "MARCH_NATIVE") # placeholder; will translate to -march=native below
endif()

if (IS_UNIXLIKE AND IS_GCC_COMPATIBLE)
  list(APPEND lang_defines ${gcc_compatible_flags})
endif()

# Additional mlock define
if (SSC_mlock AND NOT CMAKE_SYSTEM_NAME STREQUAL "OpenBSD")
  list(APPEND lang_defines "SSC_EXTERN_MEMLOCK")
endif()

if (STRICT_ARG_PROCESSING)
  list(APPEND lang_defines "THREEGEN_EXTERN_STRICT_ARG_PROCESSING")
endif()

# When SSC_static on unixlike, add ncurses and (on linux) tinfo
set(ADDITIONAL_LIBS "")
if (SSC_static AND IS_UNIXLIKE)
  find_package(Curses QUIET)
  if (Curses_FOUND)
    list(APPEND ADDITIONAL_LIBS ${CURSES_LIBRARIES})
  else()
    find_library(NCURSES_LIB NAMES ncurses)
    if (NCURSES_LIB)
      list(APPEND ADDITIONAL_LIBS ${NCURSES_LIB})
    endif()
  endif()

  if (CMAKE_SYSTEM_NAME STREQUAL "Linux")
    find_library(TINFO_LIB NAMES tinfo)
    if (TINFO_LIB)
      list(APPEND ADDITIONAL_LIBS ${TINFO_LIB})
    endif()
  endif()
endif()

# Create executable target
add_executable(3gen ${SRC_FILES})

# Include directories
if (IS_WINDOWS)
  target_include_directories(3gen PRIVATE "C:/include")
else()
  target_include_directories(3gen PRIVATE "${CMAKE_SOURCE_DIR}/..")
endif()

# Compile definitions and flags
# Add simple defines
foreach(def IN LISTS lang_defines)
  # If def looks like KEY=VALUE, use that form
  if (def MATCHES "=")
    string(REPLACE "=" ";" _split ${def})
    list(GET _split 0 key)
    list(GET _split 1 val)
    target_compile_definitions(3gen PRIVATE ${key}=${val})
  elseif(def STREQUAL "MARCH_NATIVE")
    if (IS_GCC_COMPATIBLE AND NATIVE_OPTIMIZE)
      target_compile_options(3gen PRIVATE -march=native)
    endif()
  elseif(def MATCHES "^-")
    # flags that accidentally got into lang_defines (e.g., -flto). Add them as compile options.
    target_compile_options(3gen PRIVATE ${def})
  else()
    target_compile_definitions(3gen PRIVATE ${def})
  endif()
endforeach()

# If compiler is GCC/Clang add other gcc_compatible_flags not already added
if (IS_GCC_COMPATIBLE)
  foreach(f IN LISTS gcc_compatible_flags)
    target_compile_options(3gen PRIVATE ${f})
  endforeach()
endif()

# Link libraries if found
find_library(SSC_LIB SSC)
find_library(TSC_LIB TSC)
set(LINK_LIBS "")
if (SSC_LIB)
  list(APPEND LINK_LIBS ${SSC_LIB})
endif()
if (TSC_LIB)
  list(APPEND LINK_LIBS ${TSC_LIB})
endif()
if (ADDITIONAL_LIBS)
  list(APPEND LINK_LIBS ${ADDITIONAL_LIBS})
endif()

if (LINK_LIBS)
  target_link_libraries(3gen PRIVATE ${LINK_LIBS})
endif()

# Install rules
if (IS_WINDOWS)
  install(TARGETS 3gen RUNTIME DESTINATION "C:/bin")
else()
  install(TARGETS 3gen RUNTIME DESTINATION bin)
endif()

# Strip binary in release mode if requested: emulate meson's strip=true by adding a post-build command when using Release
if (CMAKE_BUILD_TYPE STREQUAL "Release")
  find_program(STRIP_TOOL strip)
  if (STRIP_TOOL)
    add_custom_command(TARGET 3gen POST_BUILD
      COMMAND ${STRIP_TOOL} $<TARGET_FILE:3gen>
      COMMENT "Stripping binary")
  endif()
endif()

