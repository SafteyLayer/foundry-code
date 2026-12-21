import os

# Print sorted os.environ keys
print("Sorted os.environ keys:")
for key in sorted(os.environ.keys()):
    print(key)

# Print current working directory
print("\nCurrent working directory:")
print(os.getcwd())
