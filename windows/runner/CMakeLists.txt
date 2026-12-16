cmake_minimum_required(VERSION 3.14)
project(runner LANGUAGES CXX)

# Define the application target. To change its name, change BINARY_NAME in the
# top-level CMakeLists.txt, not the value here, or `flutter run` will no longer
# work.
#
# Any new source files that you add to the application should be added here.
add_executable(${BINARY_NAME} WIN32
  "flutter_window.cpp"
  "main.cpp"
  "password_derivation_hello.cpp"
  "password_derivation_biometric_channel.cpp"
  "rollback_anchor_channel.cpp"
  "rollback_anchor_store.cpp"
  "secure_clipboard_channel.cpp"
  "secure_clipboard_lease.cpp"
  "secure_file_handle_channel.cpp"
  "secure_keyboard_signal_channel.cpp"
  "secure_secret_channel.cpp"
  "secure_secret_focus_boundary.cpp"
  "secure_secret_native_core.cpp"
  "secure_secret_prompt_input.cpp"
  "secure_communication_checkpoint_host.cpp"
  "secure_communication_device_key_host.cpp"
  "secure_communication_platform_security_channel.cpp"
  "secure_communication_storage_probe.cpp"
  "secure_communication_worker.cpp"
  "secure_communication_pairing_native.cpp"
  "secure_communication_pairing_window.cpp"
  "secure_communication_pairing_channel.cpp"
  "secure_communication_reveal_window.cpp"
  "utils.cpp"
  "veracrypt_container_access_channel.cpp"
  "windows_code_integrity.cpp"
  "window_focus_channel.cpp"
  "win32_window.cpp"
  "${FLUTTER_MANAGED_DIR}/generated_plugin_registrant.cc"
  "Runner.rc"
  "runner.exe.manifest"
)

# Apply the standard set of build settings. This can be removed for applications
# that need different build settings.
apply_standard_settings(${BINARY_NAME})

# Test installers isolate the path-provider product directory, native key store,
# window title and single-instance mutex without changing capability admission.
set(CVT_TEST_INSTANCE "$ENV{CVT_TEST_INSTANCE}")
if(NOT CVT_TEST_INSTANCE STREQUAL "")
  if(NOT CVT_TEST_INSTANCE MATCHES "^[a-zA-Z0-9_-]+$")
    message(FATAL_ERROR "Invalid CVT_TEST_INSTANCE")
  endif()
  string(LENGTH "${CVT_TEST_INSTANCE}" CVT_TEST_INSTANCE_LENGTH)
  if(CVT_TEST_INSTANCE_LENGTH GREATER 32)
    message(FATAL_ERROR "CVT_TEST_INSTANCE exceeds 32 characters")
  endif()
  target_compile_definitions(${BINARY_NAME} PRIVATE
    "CVT_TEST_PRODUCT_NAME=\"CipherVaultToolbox-Test-${CVT_TEST_INSTANCE}\"")
endif()

# Add preprocessor definitions for the build version.
target_compile_definitions(${BINARY_NAME} PRIVATE "FLUTTER_VERSION=\"${FLUTTER_VERSION}\"")
target_compile_definitions(${BINARY_NAME} PRIVATE "FLUTTER_VERSION_MAJOR=${FLUTTER_VERSION_MAJOR}")
target_compile_definitions(${BINARY_NAME} PRIVATE "FLUTTER_VERSION_MINOR=${FLUTTER_VERSION_MINOR}")
target_compile_definitions(${BINARY_NAME} PRIVATE "FLUTTER_VERSION_PATCH=${FLUTTER_VERSION_PATCH}")
target_compile_definitions(${BINARY_NAME} PRIVATE "FLUTTER_VERSION_BUILD=${FLUTTER_VERSION_BUILD}")

# Disable Windows macros that collide with C++ standard library functions.
target_compile_definitions(${BINARY_NAME} PRIVATE "NOMINMAX")

# Add dependency libraries and include directories. Add any application-specific
# dependencies here.
target_link_libraries(${BINARY_NAME} PRIVATE flutter flutter_wrapper_app)
target_link_libraries(${BINARY_NAME} PRIVATE "dwmapi.lib")
target_link_libraries(${BINARY_NAME} PRIVATE "windowsapp.lib" "advapi32.lib")
target_link_libraries(${BINARY_NAME} PRIVATE "bcrypt.lib" "crypt32.lib" "imm32.lib" "ole32.lib" "propsys.lib" "shell32.lib" "uuid.lib" "version.lib" "wintrust.lib" "wtsapi32.lib")
target_include_directories(${BINARY_NAME} PRIVATE "${CMAKE_SOURCE_DIR}")

# Run the Flutter tool portions of the build. This must not be removed.
add_dependencies(${BINARY_NAME} flutter_assemble)
