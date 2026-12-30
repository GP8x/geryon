// A small Go program with DWARF for GolangDWARFFunctionFixup: register and stack
// parameters, multiple results (named, unnamed, one of them a struct), a zero-size argument and
// result, and methods.
package main

import (
	"fmt"
	"os"
	"strings"
)

type point struct {
	x, y int
}

type shape interface {
	area() float64
}

type rect struct {
	min, max point
	name     string
}

//go:noinline
func (r rect) area() float64 {
	return float64((r.max.x - r.min.x) * (r.max.y - r.min.y))
}

//go:noinline
func divmod(a, b int) (q, r int) {
	return a / b, a % b
}

//go:noinline
func split(s string) (string, string, bool) {
	before, after, found := strings.Cut(s, "=")
	return before, after, found
}

//go:noinline
func manyArgs(a, b, c, d, e, f, g, h, i, j, k, l int, m float64, n string) (int, float64) {
	return a + b + c + d + e + f + g + h + i + j + k + l, m * float64(len(n))
}

//go:noinline
func nothing(z struct{}, arr [0]int) (struct{}, [0]int) {
	return z, arr
}

//go:noinline
func midpoint(a, b point) (point, error) {
	if a == b {
		return point{}, fmt.Errorf("same point %v", a)
	}
	return point{(a.x + b.x) / 2, (a.y + b.y) / 2}, nil
}

func main() {
	q, r := divmod(len(os.Args)+17, 5)
	k, v, ok := split(strings.Join(os.Args, "="))
	s, f := manyArgs(1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 1.5, k)
	z, arr := nothing(struct{}{}, [0]int{})
	m, err := midpoint(point{0, 0}, point{q, r})
	var sh shape = rect{point{0, 0}, point{q, r}, v}
	fmt.Println(q, r, k, v, ok, s, f, z, arr, m, err, sh.area())
}
