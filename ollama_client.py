
import os
import json
import urllib.request

from dotenv import load_dotenv

load_dotenv()


class OllamaClient:

    def __init__(self):
        self.base_url = os.getenv("OLLAMA_BASE_URL")
        self.model = os.getenv("OLLAMA_MODEL")

    def ask(self, prompt, format_schema=None):

        url = f"{self.base_url}/api/generate"


        payload = {
            "model": self.model,
            "prompt": prompt,
            "stream": False,
            "keep_alive": "30m",
            "options": {
                "temperature": 0,
                "seed": 42,
                "num_ctx": 4096,
                "num_predict": 512
            },
            "format": format_schema if format_schema is not None else "json"
        }


        data = json.dumps(payload).encode("utf-8")

        request = urllib.request.Request(
            url,
            data=data,
            headers={"Content-Type": "application/json"}
        )

        with urllib.request.urlopen(request, timeout=180) as response:
            result = json.loads(response.read().decode("utf-8"))

        print("\n========== OLLAMA TOKEN METRICS ==========")
        print(f"Prompt tokens: {result.get('prompt_eval_count', 'unavailable')}")
        print(f"Generated tokens: {result.get('eval_count', 'unavailable')}")

        return result["response"]
