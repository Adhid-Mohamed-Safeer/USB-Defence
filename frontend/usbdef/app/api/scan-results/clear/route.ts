import { NextResponse } from 'next/server';

export const dynamic = 'force-dynamic';
export const runtime = 'nodejs';

const API_BASE = process.env.NEXT_PUBLIC_API_BASE;

export async function DELETE(request: Request) {
  try {
    const body = await request.json();
    const res = await fetch(`${API_BASE}/scan-results/clear`, {
      method: 'DELETE',
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify(body),
    });

    const data = await res.json();
    return NextResponse.json(data, { status: res.status });
  } catch (error) {
    console.error('Error clearing scan results:', error);
    return NextResponse.json({ error: 'Failed to clear scan results' }, { status: 500 });
  }
}
