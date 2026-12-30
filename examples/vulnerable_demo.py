# Intentionally insecure sample for testing the scanner. Never use this pattern.
password = "demo-password"
try:
    expression = input("Expression: ")
    result = eval(expression)
    print(result)
except:
    print("Something went wrong")
