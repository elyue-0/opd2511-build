/* Confirm Apple Clang supports the existing XNU authenticated-null qualifier.
 * This object is never executed. */
struct slot {
    void * __ptrauth(2, 1, 1234, "authenticates-null-values") p;
};
void set_null(struct slot *s) { s->p = 0; }
void *get_pointer(struct slot *s) { return s->p; }
