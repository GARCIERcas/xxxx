.text
.global simple
simple:
cmp $10, %edi
jge large
lea 4(%rdi), %eax
ret
large:
lea -6(%rdi), %eax
ret
