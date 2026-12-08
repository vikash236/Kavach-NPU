XRT_DIR ?= /opt/xilinx/xrt
BUILD_DIR ?= build
BIN := $(BUILD_DIR)/xrt_smoke

CXX := g++
CXXFLAGS := -std=c++17 -O3 -Wall -Wextra -I$(XRT_DIR)/include
LDFLAGS := -L$(XRT_DIR)/lib -Wl,-rpath,$(XRT_DIR)/lib -lxrt_coreutil -luuid -pthread

.PHONY: all run clean extract-assets

all: $(BIN)

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

$(BIN): xrt_smoke.cpp | $(BUILD_DIR)
	$(CXX) $(CXXFLAGS) $< -o $@ $(LDFLAGS)

extract-assets: | $(BUILD_DIR)
	@test -f /opt/xilinx/xrt/share/amdxdna/bins/xrt_smi_phx.a || { echo "Missing /opt/xilinx/xrt/share/amdxdna/bins/xrt_smi_phx.a"; exit 1; }
	cd $(BUILD_DIR) && ar x /opt/xilinx/xrt/share/amdxdna/bins/xrt_smi_phx.a validate.xclbin nop.elf

run: $(BIN) extract-assets
	./$(BIN) --device 0000:06:00.1 --xclbin $(BUILD_DIR)/validate.xclbin --elf $(BUILD_DIR)/nop.elf --kernel DPU --warmup 50 --iters 1000

clean:
	rm -rf $(BUILD_DIR)
