# Dolphin AI - Working Version for Free Replit
import subprocess
import sys

print("Installing dependencies...")
subprocess.run([sys.executable, "-m", "pip", "install", "--quiet", "transformers", "torch"], check=False)

try:
    from transformers import AutoTokenizer, AutoModelForCausalLM
    import torch
    
    # Using a smaller model that works on free tier
    model_id = "gpt2-medium"  # 345M params - works on CPU
    
    print("Loading AI model (30 seconds)...")
    
    tokenizer = AutoTokenizer.from_pretrained(model_id)
    tokenizer.pad_token = tokenizer.eos_token
    
    model = AutoModelForCausalLM.from_pretrained(
        model_id,
        torch_dtype=torch.float32,
        low_cpu_mem_usage=True
    )
    
    print("\n" + "="*60)
    print("DOLPHIN AI READY - Ask me anything!")
    print("Type 'quit' or 'exit' to stop")
    print("="*60 + "\n")
    
    while True:
        user_input = input("You: ")
        if user_input.lower() in ["quit", "exit"]:
            print("Goodbye!")
            break
        
        if not user_input.strip():
            continue
        
        # Generate response
        prompt = f"Question: {user_input}\nAnswer:"
        inputs = tokenizer(prompt, return_tensors="pt", padding=True)
        
        with torch.no_grad():
            outputs = model.generate(
                inputs.input_ids,
                max_new_tokens=150,
                temperature=0.7,
                do_sample=True,
                pad_token_id=tokenizer.eos_token_id,
                top_p=0.9
            )
        
        response = tokenizer.decode(outputs[0], skip_special_tokens=True)
        # Extract just the answer part
        answer = response.split("Answer:")[-1].strip()
        print(f"\nDolphin: {answer}\n")

except ImportError as e:
    print(f"Installation error: {e}")
    print("Please run: pip install transformers torch")
except Exception as e:
    print(f"Error: {e}")
    print("The model couldn't load. This requires adequate memory.")
