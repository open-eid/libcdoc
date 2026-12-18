# SPDX-FileCopyrightText: Estonian Information System Authority
# SPDX-License-Identifier: LGPL-2.1-or-later

add_executable(unittests
    libcdoc_boost.cpp
    ../cdoc/Crypto.cpp
    ../cdoc/DDocReader.cpp
    ../cdoc/DDocWriter.cpp
    ../cdoc/Tar.cpp
    ../cdoc/XmlReader.cpp
    ../cdoc/XmlWriter.cpp
    ../cdoc/Utils.cpp
)

target_link_libraries(unittests
    OpenSSL::SSL
    LibXml2::LibXml2
    cdoc
    Boost::unit_test_framework
    ZLIB::ZLIB
)

if(NOT IOS AND NOT ANDROID)
    add_library(TestPKCS11 MODULE TestPKCS11.cpp)
    # A driver in the test's own directory would be found by the Windows default DLL search
    set_target_properties(TestPKCS11 PROPERTIES CXX_VISIBILITY_PRESET default
        LIBRARY_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/pkcs11")
    add_dependencies(unittests TestPKCS11)
    target_compile_definitions(unittests PRIVATE TEST_PKCS11_DRIVER="$<TARGET_FILE:TestPKCS11>")
    target_link_libraries(unittests ${CMAKE_DL_LIBS})
endif()

add_test(NAME unittests
    COMMAND ${CMAKE_CURRENT_BINARY_DIR}/unittests --build_info=YES --report_level=no
    WORKING_DIRECTORY ${PROJECT_SOURCE_DIR}/test
)
if(WIN32)
    set_tests_properties(unittests PROPERTIES
        ENVIRONMENT "PATH=$<TARGET_FILE_DIR:cdoc>;$ENV{PATH}"
    )
endif()
