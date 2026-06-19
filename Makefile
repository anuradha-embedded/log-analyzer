# Cmake-free build for loganalyzer. Mirrors the CMake build closely enough to
# be used as a quick local fallback or on minimal CI images.

CXX      ?= c++
CXXFLAGS ?= -std=c++17 -O2 -Wall -Wextra -Wpedantic
CPPFLAGS += -Iinclude
LDFLAGS  += -pthread

BUILD := build-make

CORE_SRC := src/parser.cpp src/analyzer.cpp src/report.cpp src/timeutil.cpp
CORE_OBJ := $(patsubst src/%.cpp,$(BUILD)/%.o,$(CORE_SRC))

MAIN_OBJ := $(BUILD)/main.o
TEST_OBJ := $(BUILD)/test_analyzer.o

BIN      := $(BUILD)/loganalyzer
TEST_BIN := $(BUILD)/test_analyzer

.PHONY: all clean test run

all: $(BIN)

$(BUILD):
	@mkdir -p $(BUILD)

$(BUILD)/%.o: src/%.cpp | $(BUILD)
	$(CXX) $(CXXFLAGS) $(CPPFLAGS) -c $< -o $@

$(TEST_OBJ): tests/test_analyzer.cpp | $(BUILD)
	$(CXX) $(CXXFLAGS) $(CPPFLAGS) -DSAMPLE_DIR='"examples"' -c $< -o $@

$(BIN): $(CORE_OBJ) $(MAIN_OBJ)
	$(CXX) $(CXXFLAGS) $^ -o $@ $(LDFLAGS)

$(TEST_BIN): $(CORE_OBJ) $(TEST_OBJ)
	$(CXX) $(CXXFLAGS) $^ -o $@ $(LDFLAGS)

# Run the test binary from the project root so the bundled samples resolve.
test: $(TEST_BIN)
	./$(TEST_BIN)

run: $(BIN)
	./$(BIN) examples/access.log

clean:
	rm -rf $(BUILD)
