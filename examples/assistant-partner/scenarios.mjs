// Fictional questions for three kinds of partner. The API is the same for all of them: only the words differ.
export const scenarios = {
  crm: { story: "A CRM checks whether a lead booked", first: "Did James from Example Co book a demo with me this week?", next: "What time is it?" },
  scheduling: { story: "A service schedules a renewal", first: "Which two times work for a 30-minute renewal review next week?", next: "Is Tuesday at 10:00 still open?" },
  feedback: { story: "A product team asks for feedback", first: "What is one thing I found confusing about the new editor?", next: "Would a short walkthrough have helped?" },
};
