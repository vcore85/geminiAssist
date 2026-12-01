// Standalone integration harness for the production mixed-only driver.
#include "pcli/stack/mixed_inbound.hpp"

#include <iostream>

int main(int argc, char** argv) {
  if (argc != 2) {
    std::cerr << "usage: mixed_sim CONFIG\n";
    return 2;
  }
  return pcli::stack::RunMixed(argv[1], "mixed_sim");
}
