################################################################################
# Automatically-generated file. Do not edit!
# Toolchain: GNU Tools for STM32 (14.3.rel1)
################################################################################

# Add inputs and outputs from these tool invocations to the build variables 
C_SRCS += \
../third_party/ringbuf/ringbuf.c \

OBJS += \
./third_party/ringbuf/ringbuf.o \

C_DEPS += \
./third_party/ringbuf/ringbuf.d \


# Each subdirectory must supply rules for building sources it contributes
third_party/ringbuf/%.o third_party/ringbuf/%.su third_party/ringbuf/%.cyclo: ../third_party/ringbuf/%.c third_party/ringbuf/subdir.mk
	arm-none-eabi-gcc "$<" -mcpu=cortex-m4 -std=gnu11 -DUSE_FULL_LL_DRIVER -DSTM32F303xE -c -I../Core/Inc -I../third_party/ringbuf -Os -ffunction-sections -fdata-sections -Wall -fstack-usage -fcyclomatic-complexity -MMD -MP -MF"$(@:%.o=%.d)" -MT"$@" --specs=nano.specs -mfpu=fpv4-sp-d16 -mfloat-abi=hard -mthumb -o "$@"

clean: clean-third_party-2f-ringbuf

clean-third_party-2f-ringbuf:
	-$(RM) ./third_party/ringbuf/ringbuf.cyclo ./third_party/ringbuf/ringbuf.d ./third_party/ringbuf/ringbuf.o ./third_party/ringbuf/ringbuf.su

.PHONY: clean-third_party-2f-ringbuf

