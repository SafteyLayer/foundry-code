# Dolphin AI - Conversational AI Chat
import subprocess
import sys

print("Installing dependencies...")
subprocess.run([sys.executable, "-m", "pip", "install", "--quiet", "transformers", "torch"], check=False)

try:
    from transformers import AutoTokenizer, AutoModelForCausalLM
    import torch
    
    # Using DialoGPT - specifically designed for conversations
    model_id = "microsoft/DialoGPT-medium"
    
    print("Loading AI model (20 seconds)...")
    
    tokenizer = AutoTokenizer.from_pretrained(model_id)
    tokenizer.pad_token_id = tokenizer.eos_token_id
    
    model = AutoModelForCausalLM.from_pretrained(
        model_id,
        low_cpu_mem_usage=True
    )
    
    print("\n" + "="*60)
    print("DOLPHIN AI READY - Ask me anything!")
    print("Type 'quit' or 'exit' to stop")
    print("="*60 + "\n")
    
    # Keep conversation history for context
    chat_history_ids = None
    
    while True:
        user_input = input("You: ")
        if user_input.lower() in ["quit", "exit"]:
            print("Goodbye!")
            break
        
        if not user_input.strip():
            continue
        
        # Encode the user input
        new_input_ids = tokenizer.encode(user_input + tokenizer.eos_token, return_tensors='pt')
        
        # Append to chat history
        if chat_history_ids is not None:
            bot_input_ids = torch.cat([chat_history_ids, new_input_ids], dim=-1)
        else:
            bot_input_ids = new_input_ids
        
        # Limit input length to prevent memory issues
        if bot_input_ids.shape[-1] > 800:
            bot_input_ids = new_input_ids
        
        # Generate response
        with torch.no_grad():
            chat_history_ids = model.generate(
                bot_input_ids,
                max_length=bot_input_ids.shape[-1] + 100,
                pad_token_id=tokenizer.eos_token_id,
                temperature=0.8,
                top_k=50,
                top_p=0.9,
                do_sample=True
            )
        
        # Decode and print the response
        response = tokenizer.decode(chat_history_ids[:, bot_input_ids.shape[-1]:][0], skip_special_tokens=True)
        print(f"\nDolphin: {response}\n")

except ImportError as e:
    print(f"Installation error: {e}")
    print("Please run: pip install transformers torch")
except Exception as e:
    print(f"Error: {e}")
    import traceback
    traceback.print_exc()
