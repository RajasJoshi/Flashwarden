/* SPDX-License-Identifier: MIT */
/* ringbuf: a tiny byte ring buffer (demo third-party library). */
#ifndef RINGBUF_H
#define RINGBUF_H
#include <stdint.h>
#include <stddef.h>

#define RINGBUF_VERSION "1.2.0"

typedef struct {
    uint8_t *data;
    size_t size;
    size_t head;
    size_t tail;
} ringbuf_t;

void ringbuf_init(ringbuf_t *rb, uint8_t *storage, size_t size);
int ringbuf_put(ringbuf_t *rb, uint8_t value);
int ringbuf_get(ringbuf_t *rb, uint8_t *value);

#endif
