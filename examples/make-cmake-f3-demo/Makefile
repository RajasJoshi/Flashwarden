# SPDX-License-Identifier: Apache-2.0
# Demo Makefile in the style of an STM32CubeMX "Makefile" project, for
# Flashwarden's `scan --make` and `check --make`. The ring buffer is built as a
# static library to show how archive members are counted.
TARGET = f3-demo
BUILD_DIR = build
PREFIX = arm-none-eabi-
CC = $(PREFIX)gcc
AS = $(PREFIX)gcc -x assembler-with-cpp
AR = $(PREFIX)ar
CP = $(PREFIX)objcopy

C_SOURCES = Core/Src/main.c Core/Src/led.c
LIB_SOURCES = third_party/ringbuf/ringbuf.c
ASM_SOURCES = Core/Startup/startup_stm32f303retx.s

MCU = -mcpu=cortex-m4 -mthumb -mfpu=fpv4-sp-d16 -mfloat-abi=hard
C_DEFS = -DUSE_FULL_LL_DRIVER -DSTM32F303xE
C_INCLUDES = -ICore/Inc -Ithird_party/ringbuf
CFLAGS = $(MCU) $(C_DEFS) $(C_INCLUDES) -std=gnu11 -Os -Wall -ffunction-sections \
         -fdata-sections -fstack-usage -MMD -MP -MF"$(@:%.o=%.d)"
ASFLAGS = $(MCU) -MMD -MP -MF"$(@:%.o=%.d)"
LDFLAGS = $(MCU) -TSTM32F303RETX_FLASH.ld --specs=nano.specs --specs=nosys.specs \
          -Wl,-Map=$(BUILD_DIR)/$(TARGET).map -Wl,--gc-sections -static \
          -Wl,--start-group -lc -lm -Wl,--end-group

OBJECTS = $(addprefix $(BUILD_DIR)/,$(notdir $(C_SOURCES:.c=.o)))
OBJECTS += $(addprefix $(BUILD_DIR)/,$(notdir $(ASM_SOURCES:.s=.o)))
LIB_OBJECTS = $(addprefix $(BUILD_DIR)/,$(notdir $(LIB_SOURCES:.c=.o)))
vpath %.c $(sort $(dir $(C_SOURCES) $(LIB_SOURCES)))
vpath %.s $(sort $(dir $(ASM_SOURCES)))

all: $(BUILD_DIR)/$(TARGET).elf $(BUILD_DIR)/$(TARGET).bin

$(BUILD_DIR)/%.o: %.c Makefile | $(BUILD_DIR)
	$(CC) -c $(CFLAGS) $< -o $@

$(BUILD_DIR)/%.o: %.s Makefile | $(BUILD_DIR)
	$(AS) -c $(ASFLAGS) $< -o $@

$(BUILD_DIR)/libringbuf.a: $(LIB_OBJECTS)
	$(AR) rcs $@ $^

$(BUILD_DIR)/$(TARGET).elf: $(OBJECTS) $(BUILD_DIR)/libringbuf.a Makefile
	$(CC) $(OBJECTS) $(BUILD_DIR)/libringbuf.a $(LDFLAGS) -o $@

$(BUILD_DIR)/$(TARGET).bin: $(BUILD_DIR)/$(TARGET).elf
	$(CP) -O binary $< $@

$(BUILD_DIR):
	mkdir -p $@

clean:
	-rm -rf $(BUILD_DIR)

-include $(wildcard $(BUILD_DIR)/*.d)

.PHONY: all clean
