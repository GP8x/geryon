#define ANSWER 42
typedef unsigned int UINT;
typedef struct _point { int x; int y; } POINT, *PPOINT;
struct node { struct node *next; char name[16]; UINT flags : 3; UINT more : 5; };
enum color { RED, GREEN = 5, BLUE };
typedef enum { A1 = -1, A2 } signed_e;
union u { int i; float f; double d; };
int add(int a, int b);
typedef void (*callback)(void *ctx, const char *msg, ...);
struct withcb { callback cb; int (*fn)(long); };
#pragma pack(push, 1)
struct packed1 { char c; int i; };
#pragma pack(pop)
long long big[3][4];
