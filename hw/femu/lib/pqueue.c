/*
 * Copyright (c) 2014, Volkan Yazıcı <volkan.yazici@gmail.com>
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice, this
 *    list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright notice,
 *    this list of conditions and the following disclaimer in the documentation
 *    and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
 * WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
 * DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE LIABLE FOR
 * ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
 * (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
 * LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
 * ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
 * SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */


#include <stdbool.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "../inc/pqueue.h"

#define left(i)   ((i) << 1)
#define right(i)  (((i) << 1) + 1)
#define parent(i) ((i) >> 1)

pqueue_t *pqueue_init(size_t n, pqueue_cmp_pri_f cmppri, pqueue_get_pri_f getpri,
        pqueue_set_pri_f setpri, pqueue_get_pos_f getpos, pqueue_set_pos_f setpos)
{
    pqueue_t *q;

    if (!(q = malloc(sizeof(pqueue_t))))
        return NULL;

    /* Need to allocate n+1 elements since element 0 isn't used. */
    q->d = malloc((n + 1) * sizeof(void *));
    if (!q->d) {
        free(q);
        return NULL;
    }
    q->pri = malloc((n + 1) * sizeof(pqueue_pri_t));
    if (!q->pri) {
        free(q->d);
        free(q);
        return NULL;
    }

    q->size = 1;
    q->avail = q->step = (n + 1);  /* see comment above about n+1 */
    q->cmppri = cmppri;
    q->setpri = setpri;
    q->getpri = getpri;
    q->getpos = getpos;
    q->setpos = setpos;
    q->min_heap = cmppri && cmppri(2, 1) && !cmppri(1, 2);

    return q;
}

void pqueue_free(pqueue_t *q)
{
    if (!q) {
        return;
    }
    free(q->pri);
    free(q->d);
    free(q);
}

static inline void bubble_up(pqueue_t *q, size_t i, bool positioned)
{
    size_t start = i;
    size_t parent_node;
    void *moving_node = q->d[i];
    pqueue_pri_t moving_pri = q->pri[i];

    if (likely(q->min_heap)) {
        for (parent_node = parent(i);
             i > 1 && q->pri[parent_node] > moving_pri;
             i = parent_node, parent_node = parent(i)) {
            q->d[i] = q->d[parent_node];
            q->pri[i] = q->pri[parent_node];
            q->setpos(q->d[i], i);
        }
    } else {
        for (parent_node = parent(i);
             i > 1 && q->cmppri(q->pri[parent_node], moving_pri);
             i = parent_node, parent_node = parent(i)) {
            q->d[i] = q->d[parent_node];
            q->pri[i] = q->pri[parent_node];
            q->setpos(q->d[i], i);
        }
    }

    if (!positioned || i != start) {
        q->d[i] = moving_node;
        q->pri[i] = moving_pri;
        q->setpos(moving_node, i);
    }
}

void pqueue_priority_improved(pqueue_t *q, size_t pos)
{
    /* An improved key cannot fall below either child. */
    if (pos > 1) {
        q->pri[pos] = q->getpri(q->d[pos]);
        bubble_up(q, pos, true);
    } else if (pos == 1) {
        q->pri[1] = q->getpri(q->d[1]);
    }
}

static inline size_t maxchild(pqueue_t *q, size_t i)
{
    size_t child_node = left(i);

    if (child_node >= q->size) {
        return 0;
    }
    if (likely(q->min_heap)) {
        if (child_node + 1 < q->size &&
            q->pri[child_node] > q->pri[child_node + 1]) {
            child_node++;
        }
    } else if (child_node + 1 < q->size &&
               q->cmppri(q->pri[child_node], q->pri[child_node + 1])) {
        child_node++; /* use right child instead of left */
    }
    return child_node;
}

static void percolate_down(pqueue_t *q, size_t i)
{
    size_t child_node;
    void *moving_node = q->d[i];
    pqueue_pri_t moving_pri = q->pri[i];

    if (likely(q->min_heap)) {
        while ((child_node = maxchild(q, i)) &&
               moving_pri > q->pri[child_node]) {
            q->d[i] = q->d[child_node];
            q->pri[i] = q->pri[child_node];
            q->setpos(q->d[i], i);
            i = child_node;
        }
    } else {
        while ((child_node = maxchild(q, i)) &&
               q->cmppri(moving_pri, q->pri[child_node])) {
            q->d[i] = q->d[child_node];
            q->pri[i] = q->pri[child_node];
            q->setpos(q->d[i], i);
            i = child_node;
        }
    }

    q->d[i] = moving_node;
    q->pri[i] = moving_pri;
    q->setpos(moving_node, i);
}

void pqueue_remove_if(pqueue_t *q, int (*match)(void *, void *), void *arg)
{
    size_t dst = 1;

    for (size_t src = 1; src < q->size; src++) {
        void *node = q->d[src];

        if (!match || match(node, arg)) {
            q->setpos(node, 0);
        } else {
            if (src != dst) {
                q->d[dst] = node;
                q->pri[dst] = q->pri[src];
                q->setpos(node, dst);
            }
            dst++;
        }
    }
    if (dst == q->size) {
        return;
    }
    q->size = dst;
    /* Restore the compacted heap bottom up in linear time. */
    for (size_t i = (dst - 1) / 2; i > 0; i--) {
        percolate_down(q, i);
    }
}

int pqueue_insert(pqueue_t *q, void *d)
{
    void *tmp_d;
    pqueue_pri_t *tmp_p;
    size_t i;
    size_t newsize;

    if (!q) {
        return 1;
    }

    /* allocate more memory if necessary */
    if (q->size >= q->avail) {
        newsize = q->size + q->step;
        tmp_d = realloc(q->d, sizeof(void *) * newsize);
        if (!tmp_d) {
            return 1;
        }
        q->d = tmp_d;
        tmp_p = realloc(q->pri, sizeof(pqueue_pri_t) * newsize);
        if (!tmp_p) {
            return 1;
        }
        q->pri = tmp_p;
        q->avail = newsize;
    }

    /* insert item */
    i = q->size++;
    q->d[i] = d;
    q->pri[i] = q->getpri(d);
    bubble_up(q, i, false);

    return 0;
}

void pqueue_change_priority(pqueue_t *q, pqueue_pri_t new_pri, void *d)
{
    size_t posn;

    q->setpri(d, new_pri);
    posn = q->getpos(d);
    q->pri[posn] = new_pri;
    if (posn > 1 &&
        (q->min_heap ? q->pri[parent(posn)] > new_pri :
                       q->cmppri(q->pri[parent(posn)], new_pri))) {
        bubble_up(q, posn, false);
    } else {
        percolate_down(q, posn);
    }
}

/*
 * A detached element reads index 0, so a caller can test membership by its
 * index. Clear it last: when the element held the last slot, the move above
 * has just written its old index back.
 */
int pqueue_remove(pqueue_t *q, void *d)
{
    size_t posn = q->getpos(d);
    pqueue_pri_t old_pri = q->pri[posn];
    size_t last = --q->size;

    if (posn < last) {
        q->d[posn] = q->d[last];
        q->pri[posn] = q->pri[last];
        if (q->min_heap ? old_pri > q->pri[posn] :
                          q->cmppri(old_pri, q->pri[posn])) {
            bubble_up(q, posn, false);
        } else {
            percolate_down(q, posn);
        }
    }
    q->setpos(d, 0);

    return 0;
}

void *pqueue_pop(pqueue_t *q)
{
    void *head;
    size_t last;

    if (!q || q->size == 1) {
        return NULL;
    }

    head = q->d[1];
    last = --q->size;
    if (last > 1) {
        q->d[1] = q->d[last];
        q->pri[1] = q->pri[last];
        percolate_down(q, 1);
    }
    q->setpos(head, 0);

    return head;
}

void *pqueue_randpop(pqueue_t *q, uint64_t r)
{
    void *head;
    pqueue_pri_t old_pri;
    size_t ra;
    size_t last;

    if (!q || q->size == 1) {
        return NULL;
    }

    /* map the caller's number to a valid index in [1, size-1] */
    ra = r % (q->size - 1) + 1;
    head = q->d[ra];
    old_pri = q->pri[ra];

    /* replace with last element and shrink */
    last = --q->size;
    if (ra < last) {
        q->d[ra] = q->d[last];
        q->pri[ra] = q->pri[last];
        q->setpos(q->d[ra], ra);

        /*
         * Restore the heap property. Like pqueue_remove(), the replacement may
         * rank either above or below its new neighbours, so pick the direction
         * by comparing it against the element that was removed; percolating
         * down alone would leave an invalid heap when the replacement moves up.
         */
        if (q->min_heap ? old_pri > q->pri[ra] :
                          q->cmppri(old_pri, q->pri[ra])) {
            bubble_up(q, ra, false);
        } else {
            percolate_down(q, ra);
        }
    }
    q->setpos(head, 0);

    return head;
}

void pqueue_dump(pqueue_t *q, FILE *out, pqueue_print_entry_f print)
{
    int i;

    fprintf(stdout,"posn\tleft\tright\tparent\tmaxchild\t...\n");
    for (i = 1; i < q->size ;i++) {
        fprintf(stdout,
                "%d\t%d\t%d\t%d\t%ul\t",
                i,
                left(i), right(i), parent(i),
                (unsigned int)maxchild(q, i));
        print(out, q->d[i]);
    }
}

static void set_pos(void *d, size_t val)
{
    /* do nothing */
}

static void set_pri(void *d, pqueue_pri_t pri)
{
    /* do nothing */
}

void pqueue_print(pqueue_t *q, FILE *out, pqueue_print_entry_f print)
{
    pqueue_t *dup;
	void *e;

    dup = pqueue_init(q->size, q->cmppri, q->getpri, set_pri, q->getpos, set_pos);
    dup->size = q->size;
    dup->avail = q->avail;
    dup->step = q->step;

    memcpy(dup->d, q->d, (q->size * sizeof(void *)));
    memcpy(dup->pri, q->pri, (q->size * sizeof(pqueue_pri_t)));

    while ((e = pqueue_pop(dup)))
		print(out, e);

    pqueue_free(dup);
}

static int subtree_is_valid(pqueue_t *q, int pos)
{
    if ((size_t)pos < q->size && q->pri[pos] != q->getpri(q->d[pos])) {
        return 0;
    }
    if (left(pos) < q->size) {
        /* has a left child */
        if (q->cmppri(q->getpri(q->d[pos]), q->getpri(q->d[left(pos)])))
            return 0;
        if (!subtree_is_valid(q, left(pos)))
            return 0;
    }
    if (right(pos) < q->size) {
        /* has a right child */
        if (q->cmppri(q->getpri(q->d[pos]), q->getpri(q->d[right(pos)])))
            return 0;
        if (!subtree_is_valid(q, right(pos)))
            return 0;
    }
    return 1;
}

int pqueue_is_valid(pqueue_t *q)
{
    return subtree_is_valid(q, 1);
}
