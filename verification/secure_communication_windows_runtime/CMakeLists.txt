cmake_minimum_required(VERSION 3.24)
project(cvt_communication_runtime LANGUAGES CXX)
set(CVT_CORE_DLL "" CACHE FILEPATH "Freshly built product Rust DLL")
if(NOT IS_ABSOLUTE "${CVT_CORE_DLL}" OR NOT EXISTS "${CVT_CORE_DLL}")
  message(FATAL_ERROR "CVT_CORE_DLL must be an existing absolute product DLL path")
endif()
get_filename_component(REPO "${CMAKE_CURRENT_SOURCE_DIR}/../.." ABSOLUTE)
set(RUNNER "${REPO}/windows/runner")
set(EPHEMERAL "${REPO}/windows/flutter/ephemeral")
add_executable(cvt_communication_runtime
  main.cpp
  reveal_tests.cpp
  endpoint_jobs.cpp
  endpoint_faults.cpp
  endpoint_pairing.cpp
  endpoint_online.cpp
  endpoint_catalog.cpp
  online_driver.cpp
  endpoint_coordinator.cpp
  "${RUNNER}/rollback_anchor_store.cpp"
  "${RUNNER}/secure_communication_checkpoint_host.cpp"
  "${RUNNER}/secure_communication_device_key_host.cpp"
  "${RUNNER}/secure_communication_storage_probe.cpp"
  "${RUNNER}/secure_communication_platform_security_channel.cpp"
  "${RUNNER}/secure_communication_pairing_native.cpp"
  "${RUNNER}/secure_communication_pairing_window.cpp"
  "${RUNNER}/secure_communication_pairing_channel.cpp"
  "${RUNNER}/secure_communication_reveal_window.cpp"
  "${RUNNER}/secure_communication_worker.cpp"
  "${RUNNER}/secure_secret_native_core.cpp"
  "${RUNNER}/windows_code_integrity.cpp"
  "${RUNNER}/win32_window.cpp"
  "${EPHEMERAL}/cpp_client_wrapper/standard_codec.cc"
  "${EPHEMERAL}/cpp_client_wrapper/core_implementations.cc"
)
target_compile_features(cvt_communication_runtime PRIVATE cxx_std_17)
target_compile_definitions(cvt_communication_runtime PRIVATE
  NOMINMAX UNICODE _UNICODE CVT_ROLLBACK_ANCHOR_PROCESS_PROBE)
target_compile_options(cvt_communication_runtime PRIVATE /W4 /WX /wd4100 /EHsc /utf-8)
target_include_directories(cvt_communication_runtime PRIVATE
  "${RUNNER}" "${EPHEMERAL}" "${EPHEMERAL}/cpp_client_wrapper/include")
target_link_libraries(cvt_communication_runtime PRIVATE
  "${EPHEMERAL}/flutter_windows.dll.lib"
  bcrypt crypt32 dwmapi imm32 ole32 shell32 version wintrust wtsapi32)
add_custom_command(TARGET cvt_communication_runtime POST_BUILD
  COMMAND ${CMAKE_COMMAND} -E copy_if_different "${CVT_CORE_DLL}"
    "$<TARGET_FILE_DIR:cvt_communication_runtime>/cipher_vault_crypto_core.dll"
  COMMAND ${CMAKE_COMMAND} -E copy_if_different "${EPHEMERAL}/flutter_windows.dll"
    "$<TARGET_FILE_DIR:cvt_communication_runtime>/flutter_windows.dll")
enable_testing()
add_test(NAME storage_first_process COMMAND cvt_communication_runtime --storage)
add_test(NAME storage_restart COMMAND cvt_communication_runtime --storage)
set_tests_properties(storage_first_process storage_restart PROPERTIES TIMEOUT 30 RUN_SERIAL TRUE)
add_test(NAME native_channel_and_window COMMAND cvt_communication_runtime --ui)
set_tests_properties(native_channel_and_window PROPERTIES TIMEOUT 45 RUN_SERIAL TRUE)
