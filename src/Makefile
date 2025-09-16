# Makefile for DPDK application
CC = gcc
CFLAGS = -O3 -march=corei7 -DALLOW_EXPERIMENTAL_API

# Source files
SRCDIR = .
BUILDDIR = build
SOURCES = main.c
TARGET = dpdk_recv-shared

# Use pkg-config to get DPDK compilation and linking flags
PKGCONF = pkg-config

# Check if pkg-config can find DPDK
ifeq ($(shell $(PKGCONF) --exists libdpdk && echo 0),0)
	CFLAGS += $(shell $(PKGCONF) --cflags libdpdk)
	LDFLAGS += $(shell $(PKGCONF) --libs libdpdk)
else
	# Fallback to manual configuration if pkg-config fails
	CFLAGS += -I/usr/include/dpdk \
		  -I/usr/include/x86_64-linux-gnu/dpdk \
		  -I/usr/include/libnl3
	LDFLAGS += -L/usr/lib/x86_64-linux-gnu \
		   -lrte_telemetry -lrte_bpf -lrte_flow_classify \
		   -lrte_pipeline -lrte_table -lrte_port -lrte_fib \
		   -lrte_ipsec -lrte_vhost -lrte_stack -lrte_security \
		   -lrte_sched -lrte_reorder -lrte_rib -lrte_rcu \
		   -lrte_rawdev -lrte_pdump -lrte_power -lrte_member \
		   -lrte_lpm -lrte_latencystats -lrte_kni -lrte_jobstats \
		   -lrte_ip_frag -lrte_gso -lrte_gro -lrte_eventdev \
		   -lrte_efd -lrte_distributor -lrte_cryptodev \
		   -lrte_compressdev -lrte_cfgfile -lrte_bitratestats \
		   -lrte_bbdev -lrte_acl -lrte_timer -lrte_hash \
		   -lrte_metrics -lrte_cmdline -lrte_pci -lrte_ethdev \
		   -lrte_meter -lrte_net -lrte_mbuf -lrte_mempool \
		   -lrte_ring -lrte_eal -lrte_kvargs -lbsd
endif

# Object files
OBJS = $(SOURCES:%.c=$(BUILDDIR)/%.o)

# Default target
all: check-dpdk $(BUILDDIR)/$(TARGET)

# Check if DPDK is properly installed
check-dpdk:
	@echo "Checking DPDK installation..."
	@if ! $(PKGCONF) --exists libdpdk; then \
		echo "Warning: libdpdk not found via pkg-config"; \
		echo "Make sure DPDK development package is installed:"; \
		echo "  sudo apt-get install libdpdk-dev"; \
		echo "Falling back to manual configuration..."; \
	else \
		echo "DPDK found via pkg-config"; \
		echo "DPDK version: $($(PKGCONF) --modversion libdpdk)"; \
	fi

# Create build directory
$(BUILDDIR):
	mkdir -p $(BUILDDIR)

# Compile target
$(BUILDDIR)/$(TARGET): $(BUILDDIR) $(SOURCES)
	@echo "Compiling $(TARGET)..."
	$(CC) $(CFLAGS) $(SOURCES) -o $@ $(LDFLAGS)
	@echo "Build successful: $@"

# Alternative object-based compilation (uncomment if you prefer)
# $(BUILDDIR)/%.o: $(SRCDIR)/%.c | $(BUILDDIR)
# 	$(CC) $(CFLAGS) -c $< -o $@
# 
# $(BUILDDIR)/$(TARGET): $(OBJS)
# 	$(CC) $(OBJS) -o $@ $(LDFLAGS)

# Clean build files
clean:
	rm -rf $(BUILDDIR)
	@echo "Clean completed"

# Install target (optional)
install: $(BUILDDIR)/$(TARGET)
	install -d $(DESTDIR)/usr/local/bin
	install -m 755 $(BUILDDIR)/$(TARGET) $(DESTDIR)/usr/local/bin/

# Show compilation flags (for debugging)
show-flags:
	@echo "CFLAGS: $(CFLAGS)"
	@echo "LDFLAGS: $(LDFLAGS)"

# Force rebuild
rebuild: clean all

# Help target
help:
	@echo "Available targets:"
	@echo "  all        - Build the application (default)"
	@echo "  clean      - Remove build files"
	@echo "  rebuild    - Clean and build"
	@echo "  install    - Install to system"
	@echo "  show-flags - Display compilation flags"
	@echo "  check-dpdk - Check DPDK installation"
	@echo "  help       - Show this help"

# Phony targets
.PHONY: all clean install rebuild help show-flags check-dpdk

# Make sure build directory is created before compilation
$(SOURCES): | $(BUILDDIR)