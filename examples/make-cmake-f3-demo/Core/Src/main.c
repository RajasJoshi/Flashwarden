/* SPDX-License-Identifier: Apache-2.0 */
/* Demo application for Flashwarden's firmware check. */
#include "main.h"
#include "ringbuf.h"

static uint8_t storage[16];
static ringbuf_t queue;

int main(void)
{
    uint8_t step = 0;
    ringbuf_init(&queue, storage, sizeof storage);
    for (uint8_t i = 0; i < 8u; i++) {
        (void)ringbuf_put(&queue, i);
    }
    for (;;) {
        if (ringbuf_get(&queue, &step) == 0) {
            led_set((int)(step & 1u));
            (void)ringbuf_put(&queue, step);
        }
    }
}
