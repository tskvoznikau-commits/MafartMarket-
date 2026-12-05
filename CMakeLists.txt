cmake_minimum_required(VERSION 3.22.1)
project(mkcore CXX)
set(CMAKE_CXX_STANDARD 17)
# Тот же файл, что собирает Go-сервер как утилиту mkcore: единый источник правды
add_library(mkcore SHARED ../../../../../core/mkcore.cpp)
target_compile_definitions(mkcore PRIVATE MK_NO_MAIN MK_JNI)
find_library(z-lib z)
target_link_libraries(mkcore ${z-lib})
