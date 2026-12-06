import torch
from openai import OpenAI

client = OpenAI()


def handle(prompt, db):
    client.chat.completions.create(model="m", messages=[], max_tokens=200)
    db.similarity_search(prompt, filter={"tenant": "a"})
    torch.load("weights.pt", weights_only=True)
