# Manipulation Pro - Trading Academy (Ready)

## Run
1) Copy `.env.example` to `.env` and set `SESSION_SECRET`.
2) Install deps:
   npm install
3) Start:
   npm run dev
4) Open:
   http://localhost:3000/login

Default admin: admin / admin123 (change after first login).

## Features
- Login (EJS) + SQLite
- Subscription plans: basic_300 (1 lesson/day), pro_500 (3 lessons/day)
- Progress gating: must submit all assignments of a lesson to unlock next lesson
- Upload lesson assets: MP4/WEBM video, PDF, DOC/DOCX via admin on lesson page
- Security: 1 device + 1 IP; mismatch => account locked until admin unlocks

## Background/logo
Placed at:
- public/assets/bg.jpg
- public/assets/logo.jpg
(you provided image; replace files if needed)

