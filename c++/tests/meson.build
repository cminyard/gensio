foreach t : ['serial_test', 'basic_cpp_test']
    exec_file = t
    if is_windows
        exec_file += '.exe'
    endif
    test_exe = executable(
	t,
	t + '.cc',
        link_with: [
            libgensiooshcpp,
            libgensiocpp,
            libgensioosh,
            libgensio,
        ],
        include_directories: [top_inc, inc_inc, cpp_inc],
        install: false,
    )
    exe_args = []
    t_suite = ['c++']
    test(
         t,
	 test_exe,
         args: exe_args,
	 env: test_env,
         workdir: meson.current_build_dir(),
         is_parallel: false,
         timeout: 600,
         suite: t_suite,
    )
endforeach
