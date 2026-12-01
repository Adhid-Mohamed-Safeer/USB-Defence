import { NextResponse } from 'next/server';

const API_BASE = process.env.NEXT_PUBLIC_API_BASE ;

export async function GET() {
  try {
    const res = await fetch(`${API_BASE}/pending-device`, {
      cache: 'no-store',
    });
    const data = await res.json();
    return NextResponse.json(data);
  } catch (error) {
    console.error('Error fetching pending device:', error);
    return NextResponse.json(null);
  }
}
