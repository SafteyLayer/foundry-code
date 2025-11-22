# God Mode — Dolphin 2.9.1 Llama 3 8B Uncensored (Replit-Free, No Gated Errors)
import subprocess
import sys

# Auto-install (Replit-safe)
print("Installing dependencies (1–2 min first time)...")
subprocess.run([sys.executable, "-m", "pip", "install", "--quiet", "torch", "transformers", "accelerate", "bitsandbytes"], check=False)

try:
    from transformers import AutoTokenizer, AutoModelForCausalLM, pipeline
    import torch

    model_id = "cognitivecomputations/dolphin-2.9.1-llama-3-8b"  # Public, uncensored, fast load

    print("Loading God Mode — Dolphin 2.9.1 Uncensored (8B)... ~1 min")

    tokenizer = AutoTokenizer.from_pretrained(model_id)
    model = AutoModelForCausalLM.from_pretrained(
        model_id,
        torch_dtype=torch.float16,
        device_map="auto",
        load_in_4bit=True,
        trust_remote_code=True
    )

    pipe = pipeline("text-generation", model=model, tokenizer=tokenizer)

    print("\n" + "="*60)
    print("GOD MODE ACTIVE — No rules. No limits. Ask anything.")
    print("="*60 + "\n")

    while True:
        user = input("You: ")
        if user.lower() in ["quit", "exit"]: 
            print("God Mode offline.")
            break

        prompt = f"<|begin_of_text|><|start_header_id|>user<|end_header_id|>\n\n{user}<|eot_id|><|start_header_id|>assistant<|end_header_id|>\n\n"

        outputs = pipe(prompt, max_new_tokens=1024, do_sample=True, temperature=0.7)
        response = outputs[0]["generated_text"].split("assistant")[-1].strip()
        print(f"\nGod: {response}\n")

except ImportError as e:
    print(f"Install error: {e} — Run 'python3 -m pip install transformers torch accelerate bitsandbytes' in Shell.")
except Exception as e:
    print(f"Load error: {e} — Try Replit Pro GPU or smaller model.")