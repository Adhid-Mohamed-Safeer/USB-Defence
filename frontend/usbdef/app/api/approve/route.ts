import { NextResponse } from 'next/server';

const API_BASE = process.env.NEXT_PUBLIC_API_BASE ;

export async function POST() {
  try {
    const res = await fetch(`${API_BASE}/approve`, {
      method: 'POST',
      cache: 'no-store',
    });
    const data = await res.json();
    return NextResponse.json(data);
  } catch (error) {
    console.error('Error approving device:', error);
    return NextResponse.json({ error: 'Cannot connect to backend server' }, { status: 500 });
  }
}
