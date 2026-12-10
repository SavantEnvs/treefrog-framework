// Shared setup for the TreeFrog libFuzzer harnesses.
//
// The framework reads its settings through Tf::app()/Tf::appSettings(), so every harness creates
// one TWebApplication in LLVMFuzzerInitialize. Its web root is the working directory, which holds
// no config/ directory, so every setting takes its built-in default. Nothing it holds is changed by
// an input: the application object and its (default) settings are read-only across iterations.
#pragma once
#include <TWebApplication>
#include <TStdErrSystemLogger>
#include <TSystemGlobal>
#include <cstdint>
#include <cstddef>

static TWebApplication *tf_fuzz_app = nullptr;

static inline void tf_fuzz_init()
{
    if (tf_fuzz_app) {
        return;
    }
    static int argc = 1;
    static char arg0[] = "treefrog-fuzz";
    static char *argv[] = {arg0, nullptr};
    tf_fuzz_app = new TWebApplication(argc, argv);
}

#define TF_FUZZ_INITIALIZE                                          \
    extern "C" int LLVMFuzzerInitialize(int *, char ***)            \
    {                                                               \
        tf_fuzz_init();                                             \
        return 0;                                                   \
    }
