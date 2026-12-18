#include "test_support.hpp"

std::vector<TestCase>& test_registry()
{
    static std::vector<TestCase> registry;
    return registry;
}

int main()
{
    std::setvbuf(stdout, nullptr, _IONBF, 0);
    int failures = 0;
    for (const TestCase& test : test_registry())
    {
        try
        {
            test.fn();
            std::printf("[PASS] %s\n", test.name);
        }
        catch (const std::exception& e)
        {
            ++failures;
            std::printf("[FAIL] %s: %s\n", test.name, e.what());
        }
        catch (...)
        {
            ++failures;
            std::printf("[FAIL] %s: unknown exception\n", test.name);
        }
    }
    std::printf("%zu tests, %d failed\n", test_registry().size(), failures);
    return failures == 0 ? 0 : 1;
}
