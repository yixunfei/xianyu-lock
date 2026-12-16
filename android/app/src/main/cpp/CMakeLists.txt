cmake_minimum_required(VERSION 3.22.1)

project(cvt_secure_file_transaction LANGUAGES CXX)

add_library(
  cvt_secure_file_transaction
  SHARED
  secure_file_transaction.cpp
)

target_compile_options(
  cvt_secure_file_transaction
  PRIVATE
  -Wall
  -Wextra
  -Werror
)

target_compile_definitions(
  cvt_secure_file_transaction
  PRIVATE
  _FILE_OFFSET_BITS=64
)
