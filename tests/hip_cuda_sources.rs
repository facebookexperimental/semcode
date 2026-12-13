// SPDX-License-Identifier: MIT OR Apache-2.0
//
// HIP and CUDA sources are C++ with a few extra keywords. A tree whose GPU
// kernels sit in `.hip`, `.cu` and `.cuh` files must have them indexed when
// those extensions are asked for: before, the files were walked past, and a
// lookup of a kernel answered "not found" for a function defined in the tree.
use std::path::Path;
use std::process::Command;
use std::sync::Arc;

use semcode::{git, DatabaseManager};

fn git_run(repo: &Path, args: &[&str]) {
    let status = Command::new("git")
        .args(args)
        .current_dir(repo)
        // Do not inherit developer's git configuration.
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .env("GIT_AUTHOR_NAME", "Semcode Test")
        .env("GIT_AUTHOR_EMAIL", "semcode@example.com")
        .env("GIT_COMMITTER_NAME", "Semcode Test")
        .env("GIT_COMMITTER_EMAIL", "semcode@example.com")
        .status()
        .unwrap();
    assert!(status.success(), "git {args:?} failed");
}

fn write_fixture(repo: &Path) {
    // The shapes a HIP tree uses: a device helper in a header, a templated
    // `__global__` kernel with a launch bound, and host launchers that
    // name the kernel with and without its template arguments.
    std::fs::write(
        repo.join("scale.cuh"),
        "__device__ inline float twice(float v) { return v * 2.0f; }\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("scale.hip"),
        "#include \"scale.cuh\"\n\
         template <typename T>\n\
         __global__ void __launch_bounds__(64) scale_kernel(T *y, const T *x, int n)\n\
         {\n\
         \tint i = blockIdx.x * blockDim.x + threadIdx.x;\n\
         \tif (i < n)\n\
         \t\ty[i] = twice(x[i]);\n\
         }\n\
         void launch_scale(float *y, const float *x, int n)\n\
         {\n\
         \thipLaunchKernelGGL(scale_kernel<float>, dim3(1), dim3(64), 0, 0, y, x, n);\n\
         }\n\
         void launch_scale_deduced(float *y, const float *x, int n)\n\
         {\n\
         \thipLaunchKernelGGL(scale_kernel, dim3(1), dim3(64), 0, 0, y, x, n);\n\
         }\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("fill.cu"),
        "__global__ void fill_kernel(float *y, float v)\n\
         {\n\
         \ty[threadIdx.x] = v;\n\
         }\n\
         void launch_fill(float *y)\n\
         {\n\
         \tfill_kernel<<<1, 32>>>(y, 1.0f);\n\
         }\n",
    )
    .unwrap();
    // A kernel launched by name and through pointers: a local, a
    // namespace-scope variable and a static member, all initialised with
    // the kernel, and a host function that shares the last name of the
    // two qualified ones.
    std::fs::write(
        repo.join("step.hip"),
        "__global__ void step_kernel(float *y)\n\
         {\n\
         \ty[threadIdx.x] += 1.0f;\n\
         }\n\
         namespace ns {\n\
         void (*step)(float *) = step_kernel;\n\
         }\n\
         struct Steps {\n\
         \tstatic void (*step)(float *);\n\
         };\n\
         void (*Steps::step)(float *) = step_kernel;\n\
         void step(float *y)\n\
         {\n\
         \ty[0] = 0.0f;\n\
         }\n\
         void launch_step(float *y)\n\
         {\n\
         \thipLaunchKernelGGL(step_kernel, dim3(1), dim3(64), 0, 0, y);\n\
         }\n\
         void launch_step_local(float *y)\n\
         {\n\
         \tvoid (*kp)(float *) = step_kernel;\n\
         \thipLaunchKernelGGL(kp, dim3(1), dim3(64), 0, 0, y);\n\
         }\n\
         void chevron_step_local(float *y)\n\
         {\n\
         \tvoid (*kern_ptr)(float *) = step_kernel;\n\
         \tkern_ptr<<<1, 32>>>(y);\n\
         }\n\
         void launch_step_auto(float *y)\n\
         {\n\
         \tauto kp = &step_kernel;\n\
         \thipLaunchKernelGGL(kp, dim3(1), dim3(64), 0, 0, y);\n\
         \tkp<<<1, 32>>>(y);\n\
         }\n\
         void launch_step_scoped(float *y)\n\
         {\n\
         \thipLaunchKernelGGL(ns::step, dim3(1), dim3(64), 0, 0, y);\n\
         \tSteps::step<<<1, 32>>>(y);\n\
         }\n",
    )
    .unwrap();
    // Kernels named through HIP's `HIP_KERNEL_NAME(...)`, bare, with
    // template arguments, qualified, in parentheses, as an arm of `?:`
    // and before `<<<...>>>`.
    std::fs::write(
        repo.join("wrapped.hip"),
        "template <typename T>\n\
         __global__ void wrap_kernel(T *y)\n\
         {\n\
         \ty[threadIdx.x] += 1;\n\
         }\n\
         namespace gpu {\n\
         __global__ void wrap_scoped(float *y)\n\
         {\n\
         \ty[threadIdx.x] += 1.0f;\n\
         }\n\
         }\n\
         void launch_wrapped(float *y)\n\
         {\n\
         \thipLaunchKernelGGL(HIP_KERNEL_NAME(wrap_kernel), dim3(1), dim3(64), 0, 0, y);\n\
         }\n\
         void launch_wrapped_args(float *y)\n\
         {\n\
         \thipLaunchKernelGGL(HIP_KERNEL_NAME(wrap_kernel<float>), dim3(1), dim3(64), 0, 0, y);\n\
         }\n\
         void launch_wrapped_paren(float *y)\n\
         {\n\
         \thipLaunchKernelGGL((HIP_KERNEL_NAME(wrap_kernel)), dim3(1), dim3(64), 0, 0, y);\n\
         }\n\
         void launch_wrapped_either(bool c, float *y)\n\
         {\n\
         \thipLaunchKernelGGL(c ? HIP_KERNEL_NAME(wrap_kernel) : (wrap_kernel<float>), dim3(1), dim3(64), 0, 0, y);\n\
         }\n\
         void chevron_wrapped(float *y)\n\
         {\n\
         \tHIP_KERNEL_NAME(wrap_kernel)<<<1, 32>>>(y);\n\
         }\n\
         void launch_wrapped_scoped(float *y)\n\
         {\n\
         \thipLaunchKernelGGL(HIP_KERNEL_NAME(gpu::wrap_scoped), dim3(1), dim3(64), 0, 0, y);\n\
         }\n",
    )
    .unwrap();
}

async fn index_fixture(extensions: &[&str]) -> (tempfile::TempDir, Arc<DatabaseManager>, String) {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path();
    git_run(repo, &["init", "-q"]);
    write_fixture(repo);
    git_run(repo, &["add", "."]);
    git_run(repo, &["commit", "-q", "-m", "hip and cuda fixture"]);

    let git_sha = git::get_git_sha(repo).unwrap().unwrap();
    let db = Arc::new(
        DatabaseManager::new(
            repo.join(".semcode.db").to_str().unwrap(),
            repo.to_string_lossy().into_owned(),
        )
        .await
        .unwrap(),
    );
    db.create_tables().await.unwrap();
    let extensions: Vec<String> = extensions.iter().map(|e| e.to_string()).collect();
    semcode::git_range::process_git_tree(repo, &git_sha, &extensions, db.clone(), false, 1, &[])
        .await
        .unwrap();
    (dir, db, git_sha)
}

#[tokio::test]
async fn kernels_and_device_helpers_in_hip_and_cuda_files_are_indexed() {
    let (_dir, db, sha) = index_fixture(&["hip", "cu", "cuh"]).await;
    for (name, file) in [
        ("twice", "scale.cuh"),
        ("scale_kernel", "scale.hip"),
        ("launch_scale", "scale.hip"),
        ("fill_kernel", "fill.cu"),
        ("launch_fill", "fill.cu"),
    ] {
        let found = db
            .find_function_git_aware(name, &sha)
            .await
            .unwrap()
            .unwrap_or_else(|| panic!("{name} not indexed"));
        assert!(
            found.file_path.ends_with(file),
            "{name} read from {}, expected {file}",
            found.file_path
        );
    }
}

// A launch runs the kernel it names, so `callers` of a kernel names the
// host functions that launch it: the kernel as `hipLaunchKernelGGL`'s
// first argument, with or without template arguments, and `<<<...>>>`.
// Before, `callers` named none of them: it answered that no function
// calls the kernel, or listed the launch as a handover never invoked.
#[tokio::test]
async fn callers_of_a_kernel_name_the_functions_that_launch_it() {
    let (_dir, db, sha) = index_fixture(&["hip", "cu", "cuh"]).await;
    for (kernel, launchers) in [
        (
            "scale_kernel",
            &["launch_scale", "launch_scale_deduced"][..],
        ),
        ("fill_kernel", &["launch_fill"][..]),
    ] {
        let mut callers = db
            .get_function_callers_git_aware(kernel, &sha)
            .await
            .unwrap();
        callers.sort();
        assert_eq!(callers, launchers, "callers of {kernel}");

        let mut out = Vec::new();
        semcode::callchain::show_callers_to_writer(&db, kernel, &mut out, false, &sha)
            .await
            .unwrap();
        let text = String::from_utf8_lossy(&out);
        assert!(!text.contains("No functions call"), "{text}");
        // Nor is the launch listed again as a handover it never runs.
        assert!(!text.contains("Handed"), "{text}");
    }

    let mut out = Vec::new();
    semcode::callchain::show_callees_to_writer(&db, "launch_fill", &mut out, false, &sha)
        .await
        .unwrap();
    let text = String::from_utf8_lossy(&out);
    assert!(text.contains("fill_kernel"), "{text}");
}

// A launch through a pointer names the pointer, not the kernel, so only
// the launch that names the kernel is a direct caller. A local declared
// as a function pointer and initialised with the kernel is followed as a
// call through it is, and lists its launches (`hipLaunchKernelGGL` and
// `<<<...>>>`) as callers through a pointer. An `auto` local and a
// qualified pointer are not followed. A qualified pointer is not taken
// for a function that shares its last name: before, `callers step` listed
// the `hipLaunchKernelGGL(ns::step, ...)` launch as a handover of `step`.
#[tokio::test]
async fn callers_of_a_kernel_launched_through_a_pointer() {
    let (_dir, db, sha) = index_fixture(&["hip", "cu", "cuh"]).await;
    let callers = db
        .get_function_callers_git_aware("step_kernel", &sha)
        .await
        .unwrap();
    assert_eq!(callers, ["launch_step"]);

    let mut out = Vec::new();
    semcode::callchain::show_callers_to_writer(&db, "step_kernel", &mut out, false, &sha)
        .await
        .unwrap();
    let text = String::from_utf8_lossy(&out);
    for through_pointer in ["launch_step_local", "chevron_step_local"] {
        assert!(text.contains(through_pointer), "{through_pointer}: {text}");
    }
    for not_followed in ["launch_step_auto", "launch_step_scoped"] {
        assert!(!text.contains(not_followed), "{not_followed}: {text}");
    }
    assert!(!text.contains("Handed"), "{text}");

    let callers = db
        .get_function_callers_git_aware("step", &sha)
        .await
        .unwrap();
    assert!(callers.is_empty(), "{callers:?}");
    let mut out = Vec::new();
    semcode::callchain::show_callers_to_writer(&db, "step", &mut out, false, &sha)
        .await
        .unwrap();
    let text = String::from_utf8_lossy(&out);
    assert!(!text.contains("launch_step_scoped"), "{text}");
    assert!(!text.contains("Handed"), "{text}");
}

// A launch looks through `HIP_KERNEL_NAME(...)`, and through parentheses
// and `?:` around it, so each launcher is a direct caller of the kernel.
// `HIP_KERNEL_NAME` is a call too, and before, the kernel as its argument
// was also listed as handed to it and never invoked, by `callers` and by
// `registrations`. A qualified kernel was listed so under its last name.
#[tokio::test]
async fn callers_of_a_kernel_named_through_hip_kernel_name() {
    let (_dir, db, sha) = index_fixture(&["hip", "cu", "cuh"]).await;
    for (kernel, launchers) in [
        (
            "wrap_kernel",
            &[
                "chevron_wrapped",
                "launch_wrapped",
                "launch_wrapped_args",
                "launch_wrapped_either",
                "launch_wrapped_paren",
            ][..],
        ),
        ("gpu::wrap_scoped", &["launch_wrapped_scoped"][..]),
    ] {
        let mut callers = db
            .get_function_callers_git_aware(kernel, &sha)
            .await
            .unwrap();
        callers.sort();
        assert_eq!(callers, launchers, "callers of {kernel}");
    }

    for kernel in ["wrap_kernel", "wrap_scoped", "gpu::wrap_scoped"] {
        let handed = db
            .find_argument_functions_of_git_aware(kernel, &sha)
            .await
            .unwrap();
        assert!(handed.is_empty(), "{kernel}: {handed:?}");

        let mut out = Vec::new();
        semcode::callchain::show_callers_to_writer(&db, kernel, &mut out, false, &sha)
            .await
            .unwrap();
        let text = String::from_utf8_lossy(&out);
        assert!(!text.contains("Handed"), "{text}");

        let mut out = Vec::new();
        semcode::callchain::show_registrations_to_writer(&db, kernel, &mut out, &sha)
            .await
            .unwrap();
        let text = String::from_utf8_lossy(&out);
        assert!(!text.contains("Handed"), "{text}");
    }
}

#[test]
fn hip_and_cuda_extensions_are_recognised_as_cpp() {
    for path in ["k.hip", "k.cu", "k.cuh"] {
        assert!(
            semcode::file_extensions::is_supported_for_analysis(path),
            "{path}"
        );
        assert!(semcode::file_extensions::is_c_cpp_file(path), "{path}");
    }
}
