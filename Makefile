CXX          := g++
ARCH_FLAGS   ?= -march=native
TLS          ?= 0
TLS_CFLAGS   := $(if $(filter 1,$(TLS)),-DOXNB_ENABLE_TLS,)
TLS_LDFLAGS  := $(if $(filter 1,$(TLS)),-lssl -lcrypto,)

CXXFLAGS     := -std=c++20 -O3 -Wall -Wextra -Werror $(ARCH_FLAGS) -Iinclude -pthread $(TLS_CFLAGS)
SANFLAGS     := -std=c++20 -O1 -g -Wall -Wextra -Werror -Wno-maybe-uninitialized -Iinclude -pthread $(TLS_CFLAGS)
SCALAR_FLAGS := -std=c++20 -O3 -Wall -Wextra -Werror -mno-avx2 -Iinclude -pthread $(TLS_CFLAGS)

BUILD_DIR    := build

.PHONY: all lib test scalar asan tsan test-python test-tls test-v2 bench bench-100k clean

all: $(BUILD_DIR)/oxnb_search_server $(BUILD_DIR)/liboxnb_search.so $(BUILD_DIR)/test_search $(BUILD_DIR)/bench_search $(BUILD_DIR)/bench_scale_100k

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

$(BUILD_DIR)/oxnb_search_server: src/oxnb_search_server.cpp include/oxnb/search/*.hpp | $(BUILD_DIR)
	$(CXX) $(CXXFLAGS) src/oxnb_search_server.cpp -o $@ $(TLS_LDFLAGS)

lib: $(BUILD_DIR)/liboxnb_search.so
$(BUILD_DIR)/liboxnb_search.so: src/c_api.cpp include/oxnb/search/*.hpp | $(BUILD_DIR)
	$(CXX) $(CXXFLAGS) -shared -fPIC src/c_api.cpp -o $@ $(TLS_LDFLAGS)

$(BUILD_DIR)/test_search: tests/test_search.cpp include/oxnb/search/*.hpp | $(BUILD_DIR)
	$(CXX) $(CXXFLAGS) tests/test_search.cpp -o $@ $(TLS_LDFLAGS)

$(BUILD_DIR)/bench_search: bench/bench_search.cpp include/oxnb/search/*.hpp | $(BUILD_DIR)
	$(CXX) $(CXXFLAGS) bench/bench_search.cpp -o $@ $(TLS_LDFLAGS)

$(BUILD_DIR)/bench_scale_100k: bench/bench_scale_100k.cpp include/oxnb/search/*.hpp | $(BUILD_DIR)
	$(CXX) $(CXXFLAGS) bench/bench_scale_100k.cpp -o $@ $(TLS_LDFLAGS)

test: $(BUILD_DIR)/test_search
	./$(BUILD_DIR)/test_search

scalar: | $(BUILD_DIR)
	$(CXX) $(SCALAR_FLAGS) tests/test_search.cpp -o $(BUILD_DIR)/test_search_scalar $(TLS_LDFLAGS)
	./$(BUILD_DIR)/test_search_scalar

asan: | $(BUILD_DIR)
	$(CXX) $(SANFLAGS) -fsanitize=address,undefined tests/test_search.cpp -o $(BUILD_DIR)/test_search_asan $(TLS_LDFLAGS)
	ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 ./$(BUILD_DIR)/test_search_asan
	$(CXX) $(SANFLAGS) -fsanitize=address,undefined src/oxnb_search_server.cpp -o $(BUILD_DIR)/oxnb_search_server_asan $(TLS_LDFLAGS)

tsan: | $(BUILD_DIR)
	$(CXX) $(SANFLAGS) -fsanitize=thread tests/test_search.cpp -o $(BUILD_DIR)/test_search_tsan
	./$(BUILD_DIR)/test_search_tsan

test-python: $(BUILD_DIR)/oxnb_search_server $(BUILD_DIR)/liboxnb_search.so
	python3 python/test_server_e2e.py

test-tls: | $(BUILD_DIR)
	$(MAKE) -B TLS=1 $(BUILD_DIR)/oxnb_search_server
	$(CXX) $(SANFLAGS) -DOXNB_ENABLE_TLS -fsanitize=address,undefined src/oxnb_search_server.cpp -o $(BUILD_DIR)/oxnb_search_server_tls_asan -lssl -lcrypto
	python3 python/test_tls_security_e2e.py

test-v2: test-tls
	python3 python/test_v2_replication_e2e.py

bench: $(BUILD_DIR)/bench_search
	./$(BUILD_DIR)/bench_search

bench-100k: $(BUILD_DIR)/bench_scale_100k
	./$(BUILD_DIR)/bench_scale_100k

clean:
	rm -rf $(BUILD_DIR)
