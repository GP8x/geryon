"""Graphs: ``gy.graph``.

A graph here is Ghidra's AttributedGraph: vertices and edges, each with an id and attributes,
text by name. A vertex's ``Name`` is its label and its ``VertexType`` its type; an edge's
``EdgeType`` is its type. Two edges between the same vertices are two edges.

A script builds one, or takes one from a program: a function's control flow (``fn.cfg()``), the
calls around a function (``fn.call_graph()``), every call in the program (``p.call_graph()``)
and the Graph menu's graphs (``p.graph("block_flow")``). It is analyzed (dominators, loops,
single-entry single-exit regions, what reaches what, paths), laid out in any of the graph tab's
arrangements, written in a graph format, and shown in the application's graph tab, which tells
the script what the user selects, focuses and opens there (:func:`show`, Ghidra's
GraphDisplayBroker and GraphDisplayListener).

    >>> g = gy.graph.Graph("Who calls puts", type="Call Graph")
    >>> g.add_edge("main", "puts", EdgeType="Unconditional Call")
    >>> print(g.write("dot"))
    >>> for loop in fn.cfg().loops():
    ...     print(loop.header.id, [v.id for v in loop.body])
    >>> gy.graph.show(fn.call_graph(2), on_activate=lambda v: print("opened", v.name))
"""

import json
import sys
import traceback
from collections.abc import Callable, Iterable, Iterator
from typing import Any

import _geryon

__all__ = ["Graph", "Vertex", "Edge", "Loop", "Region", "Layout", "Display", "show", "formats", "arrangements"]


def formats() -> list[str]:
    """The formats :meth:`Graph.write` writes, by id: Ghidra's nine (``"csv-adjacency"``,
    ``"csv-edges"``, ``"dimacs"``, ``"dot"``, ``"gml"``, ``"graphml"``, ``"json"``, ``"matrix"``,
    ``"visio"``), ``"gexf"``, ``"cytoscape"``, ``"mermaid"``, Geryon's own ``"geryon"`` (everything:
    attributes, positions, sizes and routes) and ``"svg"``, a drawing."""
    return list(_geryon._graph_formats())


def arrangements() -> list[str]:
    """The arrangements :meth:`Graph.layout` lays a graph out in, by id, as the graph tab offers
    them: ``"layered"``, ``"tree"``, ``"tree-compact"``, ``"radial"``, ``"radial-compact"``,
    ``"balloon"``, ``"circle"``, ``"force"``, ``"force-balanced"``, ``"flow-chart"`` and
    ``"flow-chart-left"``."""
    return list(_geryon._graph_arrangements())


def _text(value) -> str:
    return value if isinstance(value, str) else str(value)


class Vertex:
    """A vertex of a :class:`Graph`: its ``id``, its attributes (``v["Color"]``, set and deleted
    the same way, each text), and the edges in and out of it. Two are equal when they are the
    same vertex of the same graph; one can be a dict's key, and ``str()`` is its id."""

    __slots__ = ("_graph", "_index")

    @classmethod
    def _of(cls, graph: "Graph", index: int) -> "Vertex":
        v = cls.__new__(cls)
        v._graph, v._index = graph, index
        return v

    @property
    def graph(self) -> "Graph":
        """The graph it is a vertex of."""
        return self._graph

    @property
    def id(self) -> str:
        """Its id, unique in its graph: a function's graph names a block by its start address."""
        return self._graph._g.vertex_id(self._index)

    @property
    def name(self) -> str:
        """Its label: its ``Name`` attribute, else its id. Setting it sets ``Name``."""
        return self._graph._g.label(self._index)

    @name.setter
    def name(self, value: str) -> None:
        """Sets its ``Name`` attribute."""
        self._graph._g.set(False, self._index, "Name", _text(value))

    @property
    def type(self) -> "str | None":
        """Its ``VertexType`` attribute, which the graph tab draws it by, or None. It can be set."""
        return self._graph._g.get(False, self._index, "VertexType")

    @type.setter
    def type(self, value: str) -> None:
        """Sets its ``VertexType`` attribute."""
        self._graph._g.set(False, self._index, "VertexType", _text(value))

    @property
    def attributes(self) -> dict[str, str]:
        """Its attributes, as a dict of their own, in the order they were set."""
        return dict(self._graph._g.attributes(False, self._index))

    def get(self, key: str, default: Any = None) -> Any:
        """The attribute ``key``, or ``default`` if it has none."""
        value = self._graph._g.get(False, self._index, key)
        return default if value is None else value

    def __getitem__(self, key: str) -> str:
        value = self._graph._g.get(False, self._index, key)
        if value is None:
            raise KeyError(key)
        return value

    def __setitem__(self, key: str, value: Any) -> None:
        self._graph._g.set(False, self._index, key, _text(value))

    def __delitem__(self, key: str) -> None:
        if not self._graph._g.unset(False, self._index, key):
            raise KeyError(key)

    @property
    def out_edges(self) -> "list[Edge]":
        """The edges from it, in the order they were added."""
        return [Edge._of(self._graph, e) for e in self._graph._g.out_edges(self._index)]

    @property
    def in_edges(self) -> "list[Edge]":
        """The edges to it, in the order they were added."""
        return [Edge._of(self._graph, e) for e in self._graph._g.in_edges(self._index)]

    @property
    def successors(self) -> "list[Vertex]":
        """The vertices its edges go to, each once, in the order of its edges."""
        return _once(Vertex._of(self._graph, self._graph._g.ends(e)[1]) for e in self._graph._g.out_edges(self._index))

    @property
    def predecessors(self) -> "list[Vertex]":
        """The vertices with edges to it, each once, in the order of those edges."""
        return _once(Vertex._of(self._graph, self._graph._g.ends(e)[0]) for e in self._graph._g.in_edges(self._index))

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Vertex) and other._graph is self._graph and other._index == self._index

    def __hash__(self) -> int:
        return hash((id(self._graph), "v", self._index))

    def __str__(self) -> str:
        return self.id

    def __repr__(self) -> str:
        return f"<Vertex {self.id}>"


class Edge:
    """An edge of a :class:`Graph`, from its ``source`` to its ``target``: its ``id`` and its
    attributes, as a :class:`Vertex` has them. Two are equal when they are the same edge."""

    __slots__ = ("_graph", "_index")

    @classmethod
    def _of(cls, graph: "Graph", index: int) -> "Edge":
        e = cls.__new__(cls)
        e._graph, e._index = graph, index
        return e

    @property
    def graph(self) -> "Graph":
        """The graph it is an edge of."""
        return self._graph

    @property
    def id(self) -> str:
        """Its id, unique in its graph: ``"1"``, ``"2"`` … unless it was given one."""
        return self._graph._g.edge_id(self._index)

    @property
    def source(self) -> Vertex:
        """The vertex it comes from."""
        return Vertex._of(self._graph, self._graph._g.ends(self._index)[0])

    @property
    def target(self) -> Vertex:
        """The vertex it goes to."""
        return Vertex._of(self._graph, self._graph._g.ends(self._index)[1])

    @property
    def type(self) -> "str | None":
        """Its ``EdgeType`` attribute, which the graph tab colors it by, or None. It can be set."""
        return self._graph._g.get(True, self._index, "EdgeType")

    @type.setter
    def type(self, value: str) -> None:
        """Sets its ``EdgeType`` attribute."""
        self._graph._g.set(True, self._index, "EdgeType", _text(value))

    @property
    def attributes(self) -> dict[str, str]:
        """Its attributes, as a dict of their own, in the order they were set."""
        return dict(self._graph._g.attributes(True, self._index))

    def get(self, key: str, default: Any = None) -> Any:
        """The attribute ``key``, or ``default`` if it has none."""
        value = self._graph._g.get(True, self._index, key)
        return default if value is None else value

    def __getitem__(self, key: str) -> str:
        value = self._graph._g.get(True, self._index, key)
        if value is None:
            raise KeyError(key)
        return value

    def __setitem__(self, key: str, value: Any) -> None:
        self._graph._g.set(True, self._index, key, _text(value))

    def __delitem__(self, key: str) -> None:
        if not self._graph._g.unset(True, self._index, key):
            raise KeyError(key)

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Edge) and other._graph is self._graph and other._index == self._index

    def __hash__(self) -> int:
        return hash((id(self._graph), "e", self._index))

    def __str__(self) -> str:
        return self.id

    def __repr__(self) -> str:
        return f"<Edge {self.id}: {self.source.id} -> {self.target.id}>"


def _once(vertices: Iterable[Vertex]) -> list[Vertex]:
    out, seen = [], set()
    for v in vertices:
        if v._index not in seen:
            seen.add(v._index)
            out.append(v)
    return out


class Loop:
    """A loop of a graph, as :meth:`Graph.loops` finds it: a natural loop (the vertices that
    reach a back edge's source without passing its header) or, where flow enters a cycle at more
    than one vertex, an irreducible region. ``header`` is its :class:`Vertex`, ``body`` its
    vertices by index (the header's among them), ``back_edges`` the edges back to the header
    (none for an irreducible one), ``parent`` the innermost loop holding it or None, ``depth``
    1 for an outermost loop, and ``irreducible`` whether it is one."""

    __slots__ = ("header", "body", "back_edges", "parent", "depth", "irreducible")

    def __repr__(self) -> str:
        return f"<Loop at {self.header.id}: {len(self.body)} vertices, depth {self.depth}>"


class Region:
    """A single-entry, single-exit region of a graph, as :meth:`Graph.regions` finds them (the
    program structure tree): what flow enters by one edge and leaves by one edge. ``entry`` and
    ``exit`` are those edges, or None where flow starts or ends in it; ``entry_vertex`` and
    ``exit_vertex`` where it does so; ``vertices`` all of it, by index; ``parent`` the region
    around it (None for the first, the whole graph) and ``children`` those in it; ``depth`` 0
    for the whole graph."""

    __slots__ = ("entry", "exit", "entry_vertex", "exit_vertex", "vertices", "parent", "children", "depth")

    def __repr__(self) -> str:
        return f"<Region of {len(self.vertices)} vertices, depth {self.depth}>"


class Layout:
    """A graph laid out, as :meth:`Graph.layout` gives it: ``arrangement`` its id,
    ``positions[v]`` each vertex's top left and ``sizes[v]`` its width and height (dicts by
    :class:`Vertex`), ``routes[e]`` each edge's points from its source to its target (by
    :class:`Edge`), ``back`` the edges laid out against the flow (a loop's way back), and
    ``bounds`` the drawing's ``(x, y, width, height)``. :meth:`Graph.write` takes it, to place
    what it writes."""

    __slots__ = ("_native", "_graph", "arrangement", "positions", "sizes", "routes", "back", "bounds")

    def __repr__(self) -> str:
        return f"<Layout {self.arrangement} of {len(self.positions)} vertices>"


class Graph:
    """An attributed graph, built by a script or taken from a program. It is iterated by vertex,
    ``len()`` is how many it has, and ``in`` takes a :class:`Vertex` or an id.

        >>> g = gy.graph.Graph("Strings and users", type="Data Flow Graph")
        >>> s = g.add_vertex("00402000", name="hello", VertexType="Data")
        >>> g.add_edge(g.add_vertex("main"), s, EdgeType="Read")
        >>> g.save("strings.graphml")
    """

    __slots__ = ("_g", "__weakref__")

    def __init__(self, name: str = "", type: str = ""):
        self._g = _geryon._Graph()
        self._g.name = _text(name)
        self._g.type = _text(type)

    @classmethod
    def _of(cls, native: Any) -> "Graph":
        g = cls.__new__(cls)
        g._g = native
        return g

    @property
    def name(self) -> str:
        """Its title, which the graph tab shows. It can be set."""
        return self._g.name

    @name.setter
    def name(self, value: str) -> None:
        """Sets its title."""
        self._g.name = _text(value)

    @property
    def type(self) -> str:
        """Its graph type's name, which says how the graph tab styles it: the Graph menu's
        (``"Call Graph"``, ``"Block Flow Graph"``, ``"Code Flow Graph"``, ``"Data Flow Graph"``;
        any with ``Flow``, ``Call`` or ``Reference`` in it) draw each vertex type in its shape
        and color as Ghidra's do. It can be set."""
        return self._g.type

    @type.setter
    def type(self, value: str) -> None:
        """Sets its graph type's name."""
        self._g.type = _text(value)

    def add_vertex(self, id: Any, name: "str | None" = None, **attributes: Any) -> Vertex:
        """Adds a vertex of an id (text; anything else as its ``str()``), with a ``name`` and
        attributes given by name, and gives it. A vertex of that id already there is given
        back, with the name and attributes set on it, as Ghidra's addVertex does."""
        v = Vertex._of(self, self._g.add_vertex(_text(id)))
        if name is not None:
            v.name = name
        for key, value in attributes.items():
            v[key] = value
        return v

    def add_edge(self, source: "Vertex | str", target: "Vertex | str", id: "str | None" = None, **attributes: Any) -> Edge:
        """Adds an edge from ``source`` to ``target`` (vertices of this graph, or ids: an id
        there's no vertex of yet is added as one), with attributes given by name, and gives it.
        Its ``id`` is the next number unless given one, which must be the graph's only edge of it."""
        edge = Edge._of(self, self._g.add_edge(self._vertex(source, add=True)._index, self._vertex(target, add=True)._index, None if id is None else _text(id)))
        for key, value in attributes.items():
            edge[key] = value
        return edge

    def vertex(self, id: Any) -> "Vertex | None":
        """The vertex of an id, or None."""
        index = self._g.vertex(_text(id))
        return None if index is None else Vertex._of(self, index)

    def edge(self, id: Any) -> "Edge | None":
        """The edge of an id, or None."""
        index = self._g.edge(_text(id))
        return None if index is None else Edge._of(self, index)

    @property
    def vertices(self) -> list[Vertex]:
        """Its vertices, in the order they were added."""
        return [Vertex._of(self, i) for i in range(self._g.vertex_count())]

    @property
    def edges(self) -> list[Edge]:
        """Its edges, in the order they were added."""
        return [Edge._of(self, i) for i in range(self._g.edge_count())]

    @property
    def roots(self) -> list[Vertex]:
        """Where flow starts in it, for the layouts and the analyses: a function's graph's entry
        block, a call graph's function; unless set (to vertices of it), the vertices nothing
        leads to, else the first. Setting ``[]`` goes back to those."""
        return [Vertex._of(self, i) for i in self._g.effective_roots()]

    @roots.setter
    def roots(self, vertices: "Iterable[Vertex | str]") -> None:
        """Sets where flow starts in it."""
        self._g.roots = [self._vertex(v)._index for v in vertices]

    def subgraph(self, vertices: "Iterable[Vertex | str]") -> "Graph":
        """Some of its vertices and the edges between them, with their ids and attributes, as a
        graph of its own (Ghidra's Display Selected as New Graph).

            >>> inner = g.subgraph(g.loops()[-1].body)
        """
        return Graph._of(self._g.subgraph([self._vertex(v)._index for v in vertices]))

    def copy(self) -> "Graph":
        """A graph of its own with everything this one has."""
        return Graph._of(self._g.copy())

    def write(self, format: str = "geryon", layout: "Layout | str | None" = None) -> str:
        """The graph in a format (one of :func:`formats`). With a :class:`Layout`, or an
        arrangement's id to lay it out in, a format that can say where vertices are says it;
        ``"svg"`` is always laid out, ``"layered"`` unless told otherwise.

            >>> open("main.dot", "w").write(fn.cfg().write("dot", layout="layered"))
        """
        return self._g.write(format, self._layout_of(layout))

    def save(self, path: Any, format: "str | None" = None, layout: "Layout | str | None" = None) -> None:
        """Writes the graph to a file, in ``format``, else the one its name ends in: ``.dot``,
        ``.graphml``, ``.gml``, ``.gexf``, ``.json``, ``.svg``, ``.geryon-graph.json`` and the rest."""
        import os
        path = os.fspath(path)
        if format is None:
            format = _format_of(path)
        text = self.write(format, layout)
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)

    def layout(self, arrangement: str = "layered", sizes: "dict[Vertex | str, tuple[float, float]] | None" = None) -> Layout:
        """Lays the graph out in an arrangement (one of :func:`arrangements`), as the graph tab
        does, with no two vertices overlapping. Each vertex is the size its label takes in a
        12-pixel monospace font, unless ``sizes`` gives it one (width, height) by vertex or id."""
        given = None
        if sizes is not None:
            given = [None] * len(self)
            for key, size in sizes.items():
                given[self._vertex(key)._index] = (float(size[0]), float(size[1]))
            for i, size in enumerate(given):
                if size is None:
                    lines = self._g.label(i).split("\n")
                    given[i] = (max(1, max(len(line) for line in lines)) * 7.2 + 8, len(lines) * 16 + 8)
        native = self._g.layout(arrangement, given)
        out = Layout.__new__(Layout)
        out._native, out._graph, out.arrangement = native, self, native.arrangement
        vertices, edges = self.vertices, self.edges
        out.positions = dict(zip(vertices, native.positions()))
        out.sizes = dict(zip(vertices, native.sizes()))
        out.routes = dict(zip(edges, native.routes()))
        out.back = [e for e, back in zip(edges, native.back()) if back]
        out.bounds = native.bounds()
        return out

    def dominators(self) -> dict[Vertex, "Vertex | None"]:
        """Each vertex the roots reach, and its immediate dominator: the last vertex every path
        from a root to it passes (None for a root)."""
        return self._tree(False)

    def post_dominators(self) -> dict[Vertex, "Vertex | None"]:
        """Each vertex and its immediate post-dominator: the first vertex every path from it to
        an exit (a vertex with no edges out; an endless loop's last) passes, None for an exit."""
        return self._tree(True)

    def loops(self) -> list[Loop]:
        """Its natural loops, and the irreducible regions they leave, outer loops first, from
        the roots' dominators.

            >>> for loop in fn.cfg().loops():
            ...     print("  " * loop.depth, loop.header.id, len(loop.body))
        """
        out = []
        for header, body, back_edges, parent, depth, irreducible in self._g.loops():
            loop = Loop.__new__(Loop)
            loop.header = Vertex._of(self, header)
            loop.body = [Vertex._of(self, v) for v in body]
            loop.back_edges = [Edge._of(self, e) for e in back_edges]
            loop.parent = out[parent] if parent >= 0 else None
            loop.depth, loop.irreducible = depth, irreducible
            out.append(loop)
        return out

    def regions(self) -> list[Region]:
        """Its single-entry, single-exit regions, nested as the program structure tree has them:
        the whole graph first, then each region after the one around it."""
        out = []
        for entry, exit, entry_vertex, exit_vertex, parent, children, vertices, depth in self._g.regions():
            r = Region.__new__(Region)
            r.entry = Edge._of(self, entry) if entry >= 0 else None
            r.exit = Edge._of(self, exit) if exit >= 0 else None
            r.entry_vertex = Vertex._of(self, entry_vertex) if entry_vertex >= 0 else None
            r.exit_vertex = Vertex._of(self, exit_vertex) if exit_vertex >= 0 else None
            r.vertices = [Vertex._of(self, v) for v in vertices]
            r.parent = out[parent] if parent >= 0 else None
            r.children, r.depth = children, depth
            out.append(r)
        for r in out:
            r.children = [out[c] for c in r.children]
        return out

    def reachable(self, source: "Vertex | str | Iterable[Vertex | str]") -> list[Vertex]:
        """What a vertex (or any of several) reaches along its edges, itself included."""
        return [Vertex._of(self, v) for v in self._g.reach(self._indices(source), True)]

    def reaching(self, target: "Vertex | str | Iterable[Vertex | str]") -> list[Vertex]:
        """What reaches a vertex (or any of several) along the edges, itself included."""
        return [Vertex._of(self, v) for v in self._g.reach(self._indices(target), False)]

    def path_edges(self, source: "Vertex | str", target: "Vertex | str") -> list[Edge]:
        """The edges on any path from ``source`` to ``target``, found in time linear in the
        graph, where listing every path can take forever (Ghidra's path highlight)."""
        return [Edge._of(self, e) for e in self._g.path_edges(self._vertex(source)._index, self._vertex(target)._index)]

    def shortest_path(self, source: "Vertex | str", target: "Vertex | str") -> "list[Vertex] | None":
        """The vertices on a path from ``source`` to ``target`` with the fewest edges, both
        included; None if there's none."""
        path = self._g.shortest_path(self._vertex(source)._index, self._vertex(target)._index)
        return None if path is None else [Vertex._of(self, v) for v in path]

    def components(self) -> list[list[Vertex]]:
        """Its strongly connected components, each one's vertices in order, a component after
        those its edges lead to. One of more than a vertex, or of one with an edge to itself,
        is a cycle (recursion, in a call graph)."""
        return [[Vertex._of(self, v) for v in c] for c in self._g.components()]

    def __len__(self) -> int:
        return self._g.vertex_count()

    def __iter__(self) -> Iterator[Vertex]:
        return iter(self.vertices)

    def __contains__(self, item: object) -> bool:
        if isinstance(item, Vertex):
            return item._graph is self
        return isinstance(item, str) and self._g.vertex(item) is not None

    def __repr__(self) -> str:
        return f"<Graph {self.name!r}: {len(self)} vertices, {self._g.edge_count()} edges>"

    # --- helpers ---

    def _vertex(self, value: "Vertex | str", add: bool = False) -> Vertex:
        if isinstance(value, Vertex):
            if value._graph is not self:
                raise ValueError(f"{value!r} is another graph's")
            return value
        if isinstance(value, Edge):
            raise TypeError("a vertex is wanted, not an edge")
        if add:
            return Vertex._of(self, self._g.add_vertex(_text(value)))
        found = self.vertex(value)
        if found is None:
            raise KeyError(f"the graph has no vertex {value}")
        return found

    def _indices(self, value) -> list[int]:
        if isinstance(value, (Vertex, str)):
            return [self._vertex(value)._index]
        return [self._vertex(v)._index for v in value]

    def _layout_of(self, layout):
        if layout is None:
            return None
        if isinstance(layout, str):
            return self._g.layout(layout, None)
        if isinstance(layout, Layout):
            if layout._graph is not self or not self._g.fits(layout._native):
                raise ValueError("the layout is of another graph, or of this one as it was: lay it out again")
            return layout._native
        raise TypeError("layout is a Layout or an arrangement's id")

    def _tree(self, post: bool) -> dict:
        idom = self._g.dominators(post)
        out = {}
        for v, d in enumerate(idom):
            if d != -2:
                out[Vertex._of(self, v)] = Vertex._of(self, d) if d >= 0 else None
        return out


def _format_of(path: str) -> str:
    """A format by a file's name: the longest extension of a format's that it ends in."""
    lower = path.lower()
    if lower.endswith(".svg"):
        return "svg"
    best = None
    for format_id, extension in _geryon._graph_extensions():
        if lower.endswith("." + extension) and (best is None or len(extension) > len(best[1])):
            best = (format_id, extension)
    if best is None:
        raise ValueError(f"{path} ends in no graph format's extension: say which, with format=")
    return best[0]


# --- Shown in the application (Ghidra's GraphDisplayBroker) ------------------------------------

_displays = {}  # by number, the displays the application may tell of
_last_display = 0


class Display:
    """A graph shown in the application's graph tab, as :func:`show` gives it (Ghidra's
    GraphDisplay). What the user does there comes back to it: ``selected`` and ``focused`` say
    what was last selected and focused, and its callbacks are called. It is ``closed`` once its
    tab closes, or shows another graph."""

    __slots__ = ("_number", "graph", "selected", "focused", "closed", "_callbacks")

    def select(self, vertices: "Iterable[Vertex | str]") -> None:
        """Selects vertices of the graph in its tab, in place of what is selected there."""
        ids = [v.id if isinstance(v, Vertex) else _text(v) for v in vertices]
        self._send("graph.select", {"vertices": ids})

    def focus(self, vertex: "Vertex | str") -> None:
        """Moves the tab's focus to a vertex, and brings it into view."""
        self._send("graph.focus", {"vertex": vertex.id if isinstance(vertex, Vertex) else _text(vertex)})

    def close(self) -> None:
        """Closes its tab."""
        self._send("graph.close", {})

    def _send(self, kind, payload):
        if not self.closed:
            _geryon._ui(kind, json.dumps({"display": self._number, **payload}))

    def __repr__(self) -> str:
        return f"<Display of {self.graph.name!r}{' (closed)' if self.closed else ''}>"


def show(graph: Graph, type: "str | None" = None, *, title: "str | None" = None, where: "str | None" = None, arrangement: "str | None" = None,
         label: "str | None" = None, color: "str | None" = None, navigate: bool = True,
         on_select: "Callable[[list[Vertex]], Any] | None" = None, on_focus: "Callable[[Vertex], Any] | None" = None,
         on_activate: "Callable[[Vertex], Any] | None" = None, on_close: "Callable[[], Any] | None" = None) -> Display:
    """Shows a graph in the application's graph tab (Ghidra's default graph display), as it is
    now: what changes in it after isn't shown. ``type`` is the graph type it is styled as (the
    graph's own unless given), ``title`` its tab's (its name), ``arrangement`` how it is laid
    out (one of :func:`arrangements`), ``label`` the attribute each vertex shows in place of its
    name and ``color`` the one naming its fill. ``where`` is ``"new"`` for a tab of its own,
    ``"reuse"`` in place of the graph in front, ``"append"`` added to it, or None as the
    ``graph.display.reuse`` setting says. With ``navigate`` a vertex opened (double-clicked)
    moves the listing to where its ``Address`` or its id names, in a graph of the program in
    front.

    The callbacks are what Ghidra's GraphDisplayListener is told, called on the console's
    thread, as hooks are, after the script has ended too: ``on_select`` with the vertices
    selected, ``on_focus`` with the one focused, ``on_activate`` with one opened and
    ``on_close`` once the tab has closed. What they print goes to the console.

    Outside the application there is no graph tab: it raises ``RuntimeError``, and
    :meth:`Graph.write` and :meth:`Graph.save` are there instead.

        >>> d = gy.graph.show(fn.cfg(), on_select=lambda vs: print([v.id for v in vs]))
        >>> d.select([fn.cfg().roots[0].id])
    """
    global _last_display
    if not isinstance(graph, Graph):
        raise TypeError("gy.graph.show() shows a gy.graph.Graph")
    if where not in (None, "new", "reuse", "append"):
        raise ValueError(f'where is "new", "reuse", "append" or None: not {where!r}')
    if arrangement is not None and arrangement not in arrangements():
        raise ValueError(f"there's no arrangement {arrangement!r}: {', '.join(arrangements())}")
    if not _geryon._has_ui():
        raise RuntimeError("gy.graph.show() needs Geryon's window: outside it, write the graph with g.write() or g.save()")
    label_hint, color_hint, focus, selected, program = graph._g.hints()
    callbacks = {"selected": on_select, "focused": on_focus, "activated": on_activate, "closed": on_close}
    _last_display += 1
    display = Display.__new__(Display)
    display._number, display.graph, display.closed, display._callbacks = _last_display, graph, False, callbacks
    display.selected = [Vertex._of(graph, v) for v in selected]
    display.focused = Vertex._of(graph, focus) if focus is not None else None
    payload = {
        "display": display._number,
        "graph": graph._g.hand_over(None if title is None else _text(title), None if type is None else _text(type)),
        "where": where,
        "arrangement": arrangement,
        "label": label if label is not None else label_hint or None,
        "color": color if color is not None else color_hint or None,
        "navigate": bool(navigate),
        "program": program or None,
        "focus": display.focused.id if display.focused is not None else None,
        "select": [v.id for v in display.selected],
    }
    _displays[display._number] = display
    _geryon._ui("graph", json.dumps(payload))
    return display


def _fire(events) -> None:
    """What the application says the user did in the graphs shown: each event's display told,
    its callback called. One that raises is reported on stderr, and the rest still run."""
    for event in events:
        display = _displays.get(event.get("display"))
        if display is None:
            continue
        kind = event.get("event")
        graph = display.graph
        args = ()
        if kind == "selected":
            display.selected = [v for v in (graph.vertex(i) for i in event.get("vertices") or []) if v is not None]
            args = (list(display.selected),)
        elif kind in ("focused", "activated"):
            vertex = graph.vertex(event.get("vertex", ""))
            if vertex is None:
                continue
            if kind == "focused":
                display.focused = vertex
            args = (vertex,)
        elif kind == "closed":
            display.closed = True
            del _displays[display._number]
        else:
            continue
        callback = display._callbacks.get(kind)
        if callback is None:
            continue
        try:
            callback(*args)
        except KeyboardInterrupt:
            raise
        except BaseException as failed:  # a callback's mistake is its own
            text = "".join(traceback.format_exception(type(failed), failed, failed.__traceback__))
            print(f"The graph {graph.name!r}'s {kind} callback failed:\n{text}", file=sys.stderr, end="")
