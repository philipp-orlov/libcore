add_library(core_json STATIC src/json.cpp src/writer.cpp)
add_library(core::json ALIAS core_json)
target_include_directories(core_json PUBLIC $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>)
target_compile_features(core_json PUBLIC cxx_std_17)
target_link_libraries(core_json PUBLIC core::base)
core_target_defaults(core_json)

if(CORE_BUILD_TESTS)
    add_executable(json_test_json tests/test_json.cpp)
    target_link_libraries(json_test_json PRIVATE core::json)
    add_test(NAME json_json COMMAND json_test_json)

    add_executable(json_test_writer tests/test_writer.cpp)
    target_link_libraries(json_test_writer PRIVATE core::json)
    target_include_directories(json_test_writer PRIVATE ${CMAKE_SOURCE_DIR}/libbase/tests ${CMAKE_SOURCE_DIR}/libbench/include)
    core_target_defaults(json_test_writer)
    add_test(NAME json_writer COMMAND json_test_writer)

    add_executable(json_test_soak tests/test_json_soak.cpp)
    target_link_libraries(json_test_soak PRIVATE core::json)
    add_test(NAME json_soak COMMAND json_test_soak)
    set_tests_properties(json_soak PROPERTIES TIMEOUT 300 LABELS soak)

    # The same parser on the snprintf/strtod path of a standard library without floating-point <charconv>
    # (libstdc++ before 11, e.g. GCC 9 on JetPack 5): not with MSVC, whose linker refuses the second definitions.
    if(NOT MSVC)
        add_executable(json_test_fallback tests/test_json.cpp src/json.cpp ${CMAKE_SOURCE_DIR}/libbase/src/number.cpp)
        target_include_directories(json_test_fallback PRIVATE include)
        target_link_libraries(json_test_fallback PRIVATE core::base)
        target_compile_features(json_test_fallback PRIVATE cxx_std_17)
        target_compile_definitions(json_test_fallback PRIVATE BASE_FP_CHARCONV=0)
        add_test(NAME json_fallback COMMAND json_test_fallback)
    endif()

    add_executable(json_fuzz fuzz/fuzz_json.cpp fuzz/fuzz_driver.cpp)
    target_link_libraries(json_fuzz PRIVATE core::json)
    add_test(NAME json_fuzz_smoke COMMAND json_fuzz --iterations=20000 --seed=1)
endif()
