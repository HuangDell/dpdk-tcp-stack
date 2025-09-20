# CMakeLists.txt for DPDK application
cmake_minimum_required(VERSION 3.12)
project(dpdk-shared VERSION 1.0.0 LANGUAGES C)

# 设置C标准
set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)

# 设置构建类型（Debug或Release）
if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release)
endif()

# 编译选项
set(CMAKE_C_FLAGS_RELEASE "-O3 -march=corei7")
set(CMAKE_C_FLAGS_DEBUG "-g -O0 -Wall -Wextra -march=corei7")

# 添加预处理器定义
add_definitions(-DALLOW_EXPERIMENTAL_API)

# 设置输出目录
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin)
set(CMAKE_LIBRARY_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/lib)
set(CMAKE_ARCHIVE_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/lib)

# 包含目录
include_directories(${CMAKE_SOURCE_DIR}/include)

# DPDK包含目录
include_directories(
    /usr/include/dpdk
    /usr/include/x86_64-linux-gnu/dpdk
    /usr/include/libnl3
)

# DPDK库搜索路径
link_directories(/usr/lib/x86_64-linux-gnu)

# 递归搜索所有子目录的源文件
file(GLOB SOURCES "${CMAKE_SOURCE_DIR}/src/*.c" "${CMAKE_SOURCE_DIR}/src/protocols/*.c"  "${CMAKE_SOURCE_DIR}/src/utils/*.c" "${CMAKE_SOURCE_DIR}/src/apps/*.c")

# 创建可执行文件
add_executable(${PROJECT_NAME} ${SOURCES})

# DPDK库列表
set(DPDK_LIBRARIES
    rte_telemetry rte_bpf rte_flow_classify rte_pipeline rte_table 
    rte_port rte_fib rte_ipsec rte_vhost rte_stack rte_security 
    rte_sched rte_reorder rte_rib rte_rcu rte_rawdev rte_pdump 
    rte_power rte_member rte_lpm rte_latencystats rte_kni rte_jobstats 
    rte_ip_frag rte_gso rte_gro rte_eventdev rte_efd rte_distributor 
    rte_cryptodev rte_compressdev rte_cfgfile rte_bitratestats 
    rte_bbdev rte_acl rte_timer rte_hash rte_metrics rte_cmdline 
    rte_pci rte_ethdev rte_meter rte_net rte_mbuf rte_mempool 
    rte_ring rte_eal rte_kvargs bsd
)

# 链接DPDK库
target_link_libraries(${PROJECT_NAME} ${DPDK_LIBRARIES})

# 添加编译选项
target_compile_options(${PROJECT_NAME} PRIVATE
    -Wall 
    -Wextra
    $<$<CONFIG:Debug>:-g -O0>
    $<$<CONFIG:Release>:-O3 -march=corei7>
)

# 安装配置
install(TARGETS ${PROJECT_NAME}
    RUNTIME DESTINATION bin
    LIBRARY DESTINATION lib
    ARCHIVE DESTINATION lib
)

install(DIRECTORY include/
    DESTINATION include/${PROJECT_NAME}
    FILES_MATCHING PATTERN "*.h"
)

# 添加自定义目标
add_custom_target(run
    COMMAND ${CMAKE_RUNTIME_OUTPUT_DIRECTORY}/${PROJECT_NAME}
    DEPENDS ${PROJECT_NAME}
    WORKING_DIRECTORY ${CMAKE_PROJECT_DIR}
    COMMENT "Running ${PROJECT_NAME}"
)

# 打印构建信息
add_custom_target(info
    COMMAND ${CMAKE_COMMAND} -E echo "=== Build Information ==="
    COMMAND ${CMAKE_COMMAND} -E echo "Project: ${PROJECT_NAME}"
    COMMAND ${CMAKE_COMMAND} -E echo "Version: ${PROJECT_VERSION}"
    COMMAND ${CMAKE_COMMAND} -E echo "Build type: ${CMAKE_BUILD_TYPE}"
    COMMAND ${CMAKE_COMMAND} -E echo "C compiler: ${CMAKE_C_COMPILER}"
    COMMAND ${CMAKE_COMMAND} -E echo "Source dir: ${CMAKE_SOURCE_DIR}"
    COMMAND ${CMAKE_COMMAND} -E echo "Binary dir: ${CMAKE_BINARY_DIR}"
    COMMAND ${CMAKE_COMMAND} -E echo "Output dir: ${CMAKE_RUNTIME_OUTPUT_DIRECTORY}"
    COMMENT "Displaying build information"
)

# 清理目标
add_custom_target(clean-all
    COMMAND ${CMAKE_COMMAND} -E remove_directory ${CMAKE_BINARY_DIR}/bin
    COMMAND ${CMAKE_COMMAND} -E remove_directory ${CMAKE_BINARY_DIR}/lib
    COMMAND ${CMAKE_COMMAND} -E echo "Cleaned all build outputs"
    COMMENT "Cleaning all build outputs"
)

# 启用测试
enable_testing()

# 如果有测试目录，添加测试
if(EXISTS "${CMAKE_SOURCE_DIR}/test")
    add_subdirectory(test)
endif()

# CPack配置（用于打包）
set(CPACK_PACKAGE_NAME ${PROJECT_NAME})
set(CPACK_PACKAGE_VERSION ${PROJECT_VERSION})
set(CPACK_PACKAGE_DESCRIPTION "DPDK Application")
set(CPACK_PACKAGE_CONTACT "your-email@example.com")
set(CPACK_GENERATOR "DEB;RPM;TGZ")
include(CPack)

# 显示源文件信息
message(STATUS "=== Project Configuration ===")
message(STATUS "Project name: ${PROJECT_NAME}")
message(STATUS "Project version: ${PROJECT_VERSION}")
message(STATUS "Build type: ${CMAKE_BUILD_TYPE}")
message(STATUS "C standard: ${CMAKE_C_STANDARD}")
message(STATUS "Source files found: ${SOURCES}")
message(STATUS "Header files found: ${HEADERS}")
message(STATUS "================================")