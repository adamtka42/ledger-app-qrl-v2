cmake_minimum_required(VERSION 3.10)

if(${CMAKE_VERSION} VERSION_LESS 3.10)
    cmake_policy(VERSION ${CMAKE_MAJOR_VERSION}.${CMAKE_MINOR_VERSION})
endif()

# project information
project(FuzzTxParser
        VERSION 1.0
	      DESCRIPTION "Fuzzing of transaction parser"
        LANGUAGES C)

# guard against bad build-type strings
if (NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE "Debug")
endif()

if (NOT CMAKE_C_COMPILER_ID MATCHES "Clang")
    message(FATAL_ERROR "Fuzzer needs to be built with Clang")
endif()

# guard against in-source builds
if(${CMAKE_SOURCE_DIR} STREQUAL ${CMAKE_BINARY_DIR})
  message(FATAL_ERROR "In-source builds not allowed. Please make a new directory (called a build directory) and run CMake from there. You may need to remove CMakeCache.txt. ")
endif()

# compatible with ClusterFuzzLite
if (NOT DEFINED ENV{LIB_FUZZING_ENGINE})
	set(FUZZ_COMPILE_FLAGS_ "-g -Wall -fsanitize=fuzzer-no-link,address,undefined")
	set(FUZZ_LINK_FLAGS_ "-fsanitize=fuzzer,address,undefined")
else()
	set(FUZZ_COMPILE_FLAGS_ "$ENV{CFLAGS} $ENV{CXXFLAGS}")
	set(FUZZ_LINK_FLAGS_ "$ENV{CFLAGS} $ENV{CXXFLAGS} $ENV{LIB_FUZZING_ENGINE}")
endif()

set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

string(REPLACE " " ";" FUZZ_COMPILE_FLAGS ${FUZZ_COMPILE_FLAGS_})
string(REPLACE " " ";" FUZZ_LINK_FLAGS ${FUZZ_LINK_FLAGS_})

include(extra/TxParser.cmake)
include(extra/TxFormat.cmake)

target_compile_options(txparser PRIVATE ${FUZZ_COMPILE_FLAGS})
target_compile_options(txformat PRIVATE ${FUZZ_COMPILE_FLAGS})
target_compile_options(txparser PRIVATE -fno-sanitize-recover=undefined)
target_compile_options(txformat PRIVATE -fno-sanitize-recover=undefined)

add_executable(fuzz_tx_parser fuzz_tx_parser.c)

target_compile_options(fuzz_tx_parser PRIVATE ${FUZZ_COMPILE_FLAGS})
target_compile_options(fuzz_tx_parser PRIVATE -fno-sanitize-recover=undefined)
target_link_options(fuzz_tx_parser PRIVATE ${FUZZ_LINK_FLAGS})
target_link_libraries(fuzz_tx_parser PUBLIC txparser)

add_executable(fuzz_tx_format fuzz_tx_format.c)

target_compile_options(fuzz_tx_format PRIVATE ${FUZZ_COMPILE_FLAGS})
target_compile_options(fuzz_tx_format PRIVATE -fno-sanitize-recover=undefined)
target_link_options(fuzz_tx_format PRIVATE ${FUZZ_LINK_FLAGS})
target_link_libraries(fuzz_tx_format PUBLIC txformat)

add_library(contract_call ../src/contract_call.c)
target_include_directories(contract_call PUBLIC ../src)
target_compile_options(contract_call PRIVATE ${FUZZ_COMPILE_FLAGS} -fno-sanitize-recover=undefined)
add_executable(fuzz_contract_call fuzz_contract_call.c)
target_compile_options(fuzz_contract_call PRIVATE ${FUZZ_COMPILE_FLAGS} -fno-sanitize-recover=undefined)
target_link_options(fuzz_contract_call PRIVATE ${FUZZ_LINK_FLAGS})
target_link_libraries(fuzz_contract_call PRIVATE contract_call)

# The actual SDK-free formatter and its real checksum dependencies are instrumented too.
add_library(contract_format ../src/ui/contract_format.c ../src/ui/datetime_format.c ../src/address_format.c
    ../src/mldsa87/shake256.c ../src/mldsa87/keccakf.c)
target_include_directories(contract_format PUBLIC ../src ../src/ui ../src/mldsa87)
target_compile_options(contract_format PRIVATE ${FUZZ_COMPILE_FLAGS} -fno-sanitize-recover=undefined)
target_link_libraries(contract_format PUBLIC contract_call txformat)
target_link_libraries(fuzz_contract_call PRIVATE contract_format)
