add_library(core_pass STATIC src/blake2b.cpp src/argon2.cpp src/bcrypt.cpp)
add_library(core::pass ALIAS core_pass)
target_include_directories(core_pass PUBLIC $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>)
target_compile_features(core_pass PUBLIC cxx_std_17)
target_link_libraries(core_pass PRIVATE core::hash)  # SHA-512 for bcryptPbkdf
core_target_defaults(core_pass)

if(CORE_BUILD_TESTS)
    add_executable(pass_test_pass tests/test_pass.cpp)
    target_link_libraries(pass_test_pass PRIVATE core::pass)
    target_include_directories(pass_test_pass PRIVATE ${CMAKE_SOURCE_DIR}/libbase/tests)
    core_target_defaults(pass_test_pass)
    add_test(NAME pass_pass COMMAND pass_test_pass)
endif()
