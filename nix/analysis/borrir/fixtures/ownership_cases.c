/* One function per row of expected.json. Declarations mirror lib/resource.h,
 * lib/event.h and nest/route.h. */
#include <stddef.h>

typedef struct pool pool;
typedef struct slab slab;
typedef struct linpool linpool;
typedef struct event event;
typedef struct rte { struct rte *next; int x; } rte;

extern pool *rp_new(pool *, const char *);
extern void rfree(void *);
extern void *mb_alloc(pool *, unsigned);
extern void *mb_realloc(void *, unsigned);
extern void mb_free(void *);
extern void *sl_alloc(slab *);
extern void sl_free(void *);
extern void *lp_alloc(linpool *, unsigned);
extern void *bird_xmalloc(unsigned);
extern void free(void *);
extern event *ev_new(pool *);
extern void ev_schedule(event *);
extern rte *rte_get_temp(void *, void *);
extern void rte_free(rte *);
extern void rte_update2(void *, const void *, rte *, void *);
extern void log(const char *, ...);
extern void cf_error(const char *, ...) __attribute__((noreturn));
#define SL_FREE(n) ({ sl_free(n); (n) = NULL; })

struct holder { int *p; };
struct node { struct node *next; int x; };

int mb_use_after_free(pool *p) { int *m = mb_alloc(p, 4); mb_free(m); return *m; }
void mb_double_free(pool *p) { int *m = mb_alloc(p, 4); mb_free(m); mb_free(m); }
int mb_realloc_old(pool *p) { int *m = mb_alloc(p, 4); int *q = mb_realloc(m, 8); int r = *m; mb_free(q); return r; }
int mb_leak(pool *p, int bad) { int *m = mb_alloc(p, 4); if (bad) return 1; mb_free(m); return 0; }
void mb_handoff(pool *p, struct holder *h) { h->p = mb_alloc(p, 4); }
void mb_logged_leak(pool *p) { char *m = mb_alloc(p, 4); log("%s", m); }
void mb_error(pool *p, int bad) { int *m = mb_alloc(p, 4); if (bad) cf_error("bad"); mb_free(m); }
int mb_branch_free(pool *p, int c) { int *m = mb_alloc(p, 4); if (c) mb_free(m); int r = *m; return r; }
void mb_same_guard(pool *p, int c) { int *m = NULL; if (c) m = mb_alloc(p, 4); log("x"); if (c) mb_free(m); }

int sl_use_after_free(slab *s) { int *m = sl_alloc(s); sl_free(m); return *m; }
void sl_macro(slab *s) { int *m = sl_alloc(s); *m = 1; SL_FREE(m); }

int lp_not_owned(linpool *l) { int *m = lp_alloc(l, 4); *m = 1; return *m; }
int x_leak(int bad) { int *m = bird_xmalloc(4); if (bad) return 1; free(m); return 0; }

void r_double_free(pool *p) { pool *q = rp_new(p, "q"); rfree(q); rfree(q); }
int r_pool_use(pool *p) { pool *q = rp_new(p, "q"); rfree(q); return mb_alloc(q, 4) != NULL; }
void r_event(pool *p) { event *e = ev_new(p); ev_schedule(e); }

int rte_after_update(void *c, void *n) { rte *e = rte_get_temp(n, n); rte_update2(c, n, e, NULL); return e->x; }
void rte_updated(void *c, void *n) { rte *e = rte_get_temp(n, n); e->x = 1; rte_update2(c, n, e, NULL); }
int rte_dropped(void *n, int bad) { rte *e = rte_get_temp(n, n); if (bad) return 1; rte_free(e); return 0; }

void walk_free(struct node *n) { for (; n; n = n->next) mb_free(n); }
void walk_free_safe(struct node *n) { struct node *t; for (; n; n = t) { t = n->next; mb_free(n); } }

int *stack_escape(void) { int x = 0; return &x; }
void stack_stored(struct holder *h) { int x = 0; h->p = &x; }
