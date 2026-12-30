// JVM corpus program: classes, interfaces, generics, exceptions, switch and lambdas.
import java.util.ArrayList;
import java.util.List;
import java.util.function.IntUnaryOperator;

public class Shapes {
  interface Shape { double area(); }

  record Circle(double r) implements Shape {
    public double area() { return Math.PI * r * r; }
  }

  record Rect(double w, double h) implements Shape {
    public double area() { return w * h; }
  }

  static final class ParseException extends Exception {
    ParseException(String msg) { super(msg); }
  }

  static int parse(String s) throws ParseException {
    if (s.isEmpty()) throw new ParseException("empty");
    int v = 0;
    for (char c : s.toCharArray()) {
      switch (c) {
        case '0', '1', '2', '3', '4', '5', '6', '7', '8', '9' -> v = v * 10 + (c - '0');
        case '_' -> { }
        default -> throw new ParseException("bad char " + c);
      }
    }
    return v;
  }

  static double total(List<? extends Shape> shapes) {
    double t = 0;
    for (Shape s : shapes) t += s.area();
    return t;
  }

  public static void main(String[] args) {
    List<Shape> shapes = new ArrayList<>();
    shapes.add(new Circle(args.length + 1));
    shapes.add(new Rect(2, 3));
    IntUnaryOperator twice = x -> x * 2;
    try {
      System.out.println(total(shapes) + twice.applyAsInt(parse("1_234")));
    } catch (ParseException e) {
      System.err.println(e.getMessage());
    }
  }
}
