from ollama_client import OllamaClient

client = OllamaClient()

response = client.ask(
    "Explain in two sentences what BGP is."
)

print("\nQwen3 response:")
print(response)
