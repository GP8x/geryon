#pragma once
#pragma pack(push, 1)
struct packed { char a; int b; };
#pragma pack(pop)
#pragma warning(disable: 4996)
#define PACKVAL 4
#pragma pack(PACKVAL)
struct p4 { char a; int b; };
