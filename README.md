# pyx86_64_asm

写着玩的, 这个库可以让你在 `python` 中内联 `x86_64` 汇编代码。

仅支持 amd64/x86_64 windows。

## 使用方法

简单演示 [test.py](./src/test.py)

```python
import ctypes
import x86_64_asm

print(x86_64_asm.fibonacci(92)) # 7540113804746346429

asm = x86_64_asm.X86_64_ASM()
asm.compile("""
#opra a, rcx
#opra b, rdx

add a, b
mov rax, a
ret
""")

add = asm.make_func([ctypes.c_int64], ctypes.c_int64)
print(add(1, 2)) # 3

def cast[T](o: object, typ: type[T]) -> T:
    asm = x86_64_asm.X86_64_ASM()
    asm.compile(f"""
#opra a, rcx
#opra b, rdx

add a, 8
mov [a], b
ret
    """)

    caster = asm.make_func([ctypes.c_int64, ctypes.c_int64], None)
    caster(id(o), id(typ))
    return o

class A:
    def func(self):
        print("A.func")

class B:
    def func(self):
        print("B.func")

a = A()
b = cast(a, B)
b.func() # B.func
```
