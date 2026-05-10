cmake_minimum_required(VERSION 3.10)
project(pkcs11-demo C)

set(CMAKE_C_STANDARD 11)

find_package(OpenSSL REQUIRED)

add_executable(pkcs11_demo
    src/main.c
    src/pkcs11_demo.c
    src/entropy.c
)

target_include_directories(pkcs11_demo PRIVATE src)
target_link_libraries(pkcs11_demo PRIVATE OpenSSL::Crypto m)

# SoftHSM이 설치되어 있으면 PKCS#11 연동 테스트도 가능
# find_package(PKCS11)  # 별도 설정 필요
