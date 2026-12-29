#include "nix/store/derivations.hh"
#include "nix/store/globals.hh"
#include "nix/store/store-open.hh"

#include <cstdint>
#include <ctime>
#include <iostream>
#include <iterator>
#include <stdexcept>
#include <string>

using namespace nix;

static uint64_t cpuNanos()
{
    timespec t;
    if (clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &t) != 0)
        throw std::runtime_error("cannot read CPU clock");
    return t.tv_sec * 1'000'000'000ULL + t.tv_nsec;
}

static uint64_t measure(unsigned count, auto operation)
{
    auto run = [&](unsigned iterations) {
        for (unsigned i = 0; i < iterations; ++i) {
            auto result = operation();
            // Keep the result observable without copying it or timing any I/O.
            asm volatile("" : : "g"(&result) : "memory");
        }
    };
    run(100);
    auto start = cpuNanos();
    run(count);
    return cpuNanos() - start;
}

int main(int argc, char ** argv)
try {
    if (argc != 2 && argc != 5)
        throw std::runtime_error("expected a name and optionally three iteration counts");

    initLibStore(false);
    auto store = openStore("dummy://");
    ExperimentalFeatureSettings settings;
    settings.experimentalFeatures = std::set<ExperimentalFeature>{ExperimentalFeature::DynamicDerivations};
    const std::string bytes(std::istreambuf_iterator<char>{std::cin}, {});
    auto parse = [&] { return parseDerivation(*store, std::string(bytes), argv[1], settings); };
    auto drv = parse();
    auto serialize = [&] { return drv.unparse(*store, false); };

    if (argc == 2) {
        std::cout << serialize();
    } else {
        // The parent divides each CPU duration by its matching iteration count.
        auto readTime = measure(std::stoul(argv[2]), parse);
        auto writeTime = measure(std::stoul(argv[3]), serialize);
        auto roundTripTime = measure(std::stoul(argv[4]), [&] { return parse().unparse(*store, false); });
        std::cout << readTime << ' ' << writeTime << ' ' << roundTripTime << '\n';
    }
} catch (const std::exception & error) {
    std::cerr << "Nix driver failed: " << error.what() << '\n';
    return 1;
}
