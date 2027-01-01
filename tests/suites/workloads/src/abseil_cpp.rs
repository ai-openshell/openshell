// SPDX-License-Identifier: Apache-2.0

//! Compiling and running a C++ project against `abseil-cpp`.

use testkit::{Context, ResultExt as _, policy};

const IMAGE_ENV: &str = "OPENSHELL_TEST_ABSEIL_IMAGE";
const ABSEIL_TAG: &str = "20250127.0";

const APP_CMAKE: &str = r#"cmake_minimum_required(VERSION 3.16)
project(openshell_abseil_probe LANGUAGES CXX)
set(CMAKE_CXX_STANDARD 17)
set(ABSL_BUILD_TESTING OFF CACHE BOOL "" FORCE)
add_subdirectory(/sandbox/abseil-cpp abseil-build)
add_executable(app main.cc)
target_link_libraries(app PRIVATE absl::strings)
"#;

const APP_MAIN: &str = r#"#include <iostream>
#include "absl/strings/str_cat.h"

int main() {
    std::cout << absl::StrCat("openshell-", "abseil-", 42) << "\n";
    return 0;
}
"#;

/// Build `absl::strings` from `abseil-cpp` with CMake and Ninja, link a small
/// C++ binary against it, and verify the binary runs.
#[testkit::test]
async fn compile_abseil_cpp(cx: &mut Context) -> testkit::Result {
    let test_policy = crate::deny_all_policy()?;

    let sandbox = if let Some(image) = crate::image_override(IMAGE_ENV) {
        crate::create_privileged_sandbox(cx, "ab", &image, &test_policy).await?
    } else {
        let mut setup_policy = crate::apt_setup_policy()?;
        policy::allow(&mut setup_policy, "github", "github.com", 443, &["/**"]);
        let sandbox =
            crate::create_privileged_sandbox(cx, "ab", crate::DEFAULT_IMAGE, &setup_policy).await?;
        crate::apt_install(
            &sandbox,
            &[
                "build-essential",
                "cmake",
                "ninja-build",
                "git",
                "ca-certificates",
            ],
        )
        .await?;
        let clone = format!(
            "mkdir -p /sandbox && git clone --depth 1 --branch {ABSEIL_TAG} \
             https://github.com/abseil/abseil-cpp.git /sandbox/abseil-cpp"
        );
        sandbox
            .exec(["sh", "-c", &clone])
            .await?
            .success()
            .context("clone abseil-cpp")?;
        policy::set(&sandbox, &test_policy).await?;
        sandbox
    };

    let build_and_run = format!(
        r#"set -eu
mkdir -p /sandbox/app
cat <<'EOF' > /sandbox/app/CMakeLists.txt
{APP_CMAKE}
EOF
cat <<'EOF' > /sandbox/app/main.cc
{APP_MAIN}
EOF
cmake -S /sandbox/app -B /sandbox/app/build -G Ninja
cmake --build /sandbox/app/build --target app
/sandbox/app/build/app
"#
    );
    let output = sandbox.exec(["sh", "-c", &build_and_run]).await?;
    output
        .success()
        .context("build and run abseil-cpp probe")?
        .expect_stdout("openshell-abseil-42")?;

    Ok(())
}
