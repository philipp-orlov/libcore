add_library(core_crypt STATIC src/aes.cpp src/bignum.cpp src/chacha.cpp src/chacha_x86.cpp src/ecdsa.cpp src/ed25519.cpp src/mlkem.cpp src/nacl_box.cpp src/p256.cpp
                              src/p384.cpp src/p521.cpp src/random.cpp src/rsa.cpp src/x25519.cpp)
add_library(core::crypt ALIAS core_crypt)
target_include_directories(core_crypt PUBLIC $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>)
target_compile_features(core_crypt PUBLIC cxx_std_17)
target_link_libraries(core_crypt PUBLIC core::hash PRIVATE core::base)
if(WIN32)
    target_link_libraries(core_crypt PRIVATE bcrypt)
endif()
core_target_defaults(core_crypt)

# The differential fuzzer against OpenSSL (fuzz/): a libFuzzer executable, so the compiler must be Clang.
#   cmake -DCMAKE_CXX_COMPILER=clang++ -DCRYPT_BUILD_FUZZ=ON ...; libcrypt/fuzz_crypt_diff -max_total_time=3600
option(CRYPT_BUILD_FUZZ "Build the fuzz targets of libcrypt (Clang and OpenSSL)" OFF)
if(CRYPT_BUILD_FUZZ)
    find_package(OpenSSL REQUIRED)
    add_executable(fuzz_crypt_diff fuzz/fuzz_crypt_diff.cpp)
    target_link_libraries(fuzz_crypt_diff PRIVATE core::crypt core::base OpenSSL::Crypto)
    target_compile_options(fuzz_crypt_diff PRIVATE -fsanitize=fuzzer,address,undefined)
    target_link_options(fuzz_crypt_diff PRIVATE -fsanitize=fuzzer,address,undefined)
    # The oracle for what OpenSSL does not have.
    find_library(CRYPT_SODIUM sodium)
    if(CRYPT_SODIUM)
        target_link_libraries(fuzz_crypt_diff PRIVATE ${CRYPT_SODIUM})
        target_compile_definitions(fuzz_crypt_diff PRIVATE CRYPT_FUZZ_SODIUM=1)
    endif()
    core_target_defaults(fuzz_crypt_diff)
endif()

if(CORE_BUILD_TESTS)
    foreach(name aes bignum chacha ed25519 hkdf hmac mlkem nacl_box p256 p384 p521 random rsa x25519)
        add_executable(crypt_test_${name} tests/test_${name}.cpp)
        target_link_libraries(crypt_test_${name} PRIVATE core::crypt)
        target_include_directories(crypt_test_${name} PRIVATE ${CMAKE_SOURCE_DIR}/libbase/tests)
        core_target_defaults(crypt_test_${name})
        add_test(NAME crypt_${name} COMMAND crypt_test_${name})
    endforeach()

    # The Wycheproof vectors are not in the repository: tools/fetch_wycheproof.sh downloads them.
    set(CRYPT_WYCHEPROOF_DIR "" CACHE PATH "Directory of the Wycheproof test vectors; empty: the test is not run")
    add_executable(crypt_test_wycheproof tests/test_wycheproof.cpp)
    target_link_libraries(crypt_test_wycheproof PRIVATE core::crypt core::base core::json)
    core_target_defaults(crypt_test_wycheproof)
    # The constant-time test needs Valgrind: its header to mark the secrets, and the program to run the test.
    find_program(CRYPT_VALGRIND valgrind)
    find_path(CRYPT_VALGRIND_INCLUDE valgrind/memcheck.h)
    if(CRYPT_VALGRIND AND CRYPT_VALGRIND_INCLUDE AND NOT CORE_SANITIZE)
        add_executable(crypt_test_consttime tests/test_consttime.cpp)
        target_link_libraries(crypt_test_consttime PRIVATE core::crypt)
        target_include_directories(crypt_test_consttime PRIVATE ${CMAKE_SOURCE_DIR}/libbase/tests ${CRYPT_VALGRIND_INCLUDE})
        core_target_defaults(crypt_test_consttime)
        add_test(NAME crypt_consttime
                 COMMAND ${CRYPT_VALGRIND} --quiet --error-exitcode=1
                         --suppressions=${CMAKE_CURRENT_SOURCE_DIR}/tests/consttime.supp $<TARGET_FILE:crypt_test_consttime>)
    endif()

    # The timing test (the dudect method). It is not a ctest test: its result depends on what else the computer does.
    add_executable(crypt_timing tools/timing.cpp)
    target_link_libraries(crypt_timing PRIVATE core::crypt core::base)
    core_target_defaults(crypt_timing)

    if(CRYPT_WYCHEPROOF_DIR)
        add_test(NAME crypt_wycheproof COMMAND crypt_test_wycheproof ${CRYPT_WYCHEPROOF_DIR})
    endif()
endif()
