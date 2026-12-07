/* Included into the generated sources: bison frees its old parser stack only
 * when that isn't the on-stack one, which borrIR can't follow. Under another
 * name it isn't malloc/free, so the .Y actions are checked without the noise. */
void *bison_stack_alloc(__SIZE_TYPE__ size);
void bison_stack_free(void *ptr);
#define YYMALLOC bison_stack_alloc
#define YYFREE bison_stack_free
